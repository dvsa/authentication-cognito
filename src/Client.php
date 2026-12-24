<?php

declare(strict_types=1);

namespace Dvsa\Authentication\Cognito;

use ArrayAccess;
use ArrayObject;
use Aws\CognitoIdentityProvider\CognitoIdentityProviderClient;
use Aws\Exception\AwsException;
use Dvsa\Contracts\Auth\AccessTokenInterface;
use Dvsa\Contracts\Auth\CreatesResourceOwners;
use Dvsa\Contracts\Auth\Exceptions\ChallengeException;
use Dvsa\Contracts\Auth\Exceptions\ClientException;
use Dvsa\Contracts\Auth\Exceptions\InvalidTokenException;
use Dvsa\Contracts\Auth\OAuthClientInterface;
use Dvsa\Contracts\Auth\ResourceOwnerInterface;
use Firebase\JWT\CachedKeySet;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\Psr7\HttpFactory;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;

/**
 * @api
 */
class Client implements OAuthClientInterface
{
    use CreatesResourceOwners;

    /**
     * When checking nbf, iat or expiration times on tokens, we want to provide
     * some extra leeway time to account for clock skew.
     */
    public static int $leeway = 0;

    /**
     * How long a cached JWKS may be trusted before it is re-fetched.
     *
     * This deliberately does not default to null (i.e. "inherit the pool's own lifetime"). A key
     * that Cognito has revoked is still a *known* key id, so it never triggers the unknown-kid
     * re-fetch that would evict it. Against a pool with no default lifetime — which is what
     * several PSR-6 implementations ship with — the client would go on accepting tokens signed by
     * a revoked key indefinitely. An expiry puts a ceiling on that window.
     */
    public const DEFAULT_JWKS_CACHE_TTL = 3600;

    /** @var ArrayAccess<string, Key>|null */
    protected ?ArrayAccess $jwtWebKeys = null;

    protected ?ClientInterface $httpClient = null;

    protected ?CacheItemPoolInterface $cache = null;

    protected ?int $cacheExpiresAfter = self::DEFAULT_JWKS_CACHE_TTL;

    protected bool $cacheRateLimit = true;

    protected ?string $issuer = null;

    public function __construct(
        protected CognitoIdentityProviderClient $cognitoClient,
        protected string $clientId,
        protected string $clientSecret,
        protected string $poolId,
        ?CacheItemPoolInterface $cache = null
    ) {
        $this->cache = $cache;
        $this->resourceOwnerClass = CognitoUser::class;
    }

    /**
     * @inheritDoc
     *
     * @see https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminCreateUser.html
     */
    public function register(string $identifier, string $password, array $attributes = []): ResourceOwnerInterface
    {
        try {
            $response = $this->cognitoClient->adminCreateUser([
                'MessageAction' => 'SUPPRESS',
                'TemporaryPassword' => $password,
                'UserAttributes' => $this->formatAttributes($attributes),
                'UserPoolId' => $this->poolId,
                'Username' => $identifier,
            ]);

            $attributes = CognitoUser::prepareAwsResponse(($response->get('User') ?? []));

            return $this->createResourceOwner($attributes);
        } catch (AwsException $e) {
            throw new ClientException((string) $e->getAwsErrorMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @inheritDoc
     *
     * @see https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminInitiateAuth.html
     */
    public function authenticate(string $identifier, string $password): AccessTokenInterface
    {
        try {
            $response = $this->cognitoClient->adminInitiateAuth(
                [
                    'AuthFlow'       => 'ADMIN_USER_PASSWORD_AUTH',
                    'AuthParameters' => [
                        'USERNAME'    => $identifier,
                        'PASSWORD'    => $password,
                        'SECRET_HASH' => $this->cognitoSecretHash($identifier),
                    ],
                    'ClientId'       => $this->clientId,
                    'UserPoolId'     => $this->poolId,
                ]
            );

            return $this->handleAuthResponse($response->toArray());
        } catch (AwsException $e) {
            throw new ClientException((string) $e->getAwsErrorMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @see https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminRespondToAuthChallenge.html
     *
     * @param array<string, string> $challengeResponses
     *
     * @throws ClientException when there is an issue with authenticating a user.
     * @throws ChallengeException when a challenge is returned for this user.
     */
    public function responseToAuthChallenge(string $challengeName, array $challengeResponses, string $session): AccessTokenInterface
    {
        $this->assertSupportedChallengeName($challengeName);

        try {
            $identifier = $challengeResponses['USERNAME'] ?? null;
            if ($identifier === null || $identifier === '') {
                throw new ClientException("ChallengeResponse must contain 'USERNAME'");
            }

            if (!array_key_exists('SECRET_HASH', $challengeResponses)) {
                $challengeResponses['SECRET_HASH'] = $this->cognitoSecretHash($identifier);
            }

            $response = $this->cognitoClient->adminRespondToAuthChallenge(
                [
                    'ChallengeName'      => $challengeName,
                    'ChallengeResponses' => $challengeResponses,
                    'ClientId'           => $this->clientId,
                    'Session'            => $session,
                    'UserPoolId'         => $this->poolId,
                ]
            );

            return $this->handleAuthResponse($response->toArray());
        } catch (AwsException $e) {
            throw new ClientException((string) $e->getAwsErrorMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @inheritDoc
     *
     * @see https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminSetUserPassword.html
     */
    public function changePassword(string $identifier, string $newPassword, bool $permanent = true): bool
    {
        try {
            $this->cognitoClient->adminSetUserPassword([
                'Username' => $identifier,
                'UserPoolId' => $this->poolId,
                'Password' => $newPassword,
                'Permanent' => $permanent,
            ]);

            return true;
        } catch (AwsException $e) {
            throw new ClientException((string) $e->getAwsErrorMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @inheritDoc
     */
    public function changeAttribute(string $identifier, string $key, string $value): bool
    {
        return $this->changeAttributes($identifier, [$key => $value]);
    }

    /**
     * @inheritDoc
     *
     * @see https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminUpdateUserAttributes.html
     */
    public function changeAttributes(string $identifier, array $attributes): bool
    {
        try {
            $this->cognitoClient->adminUpdateUserAttributes([
                'Username' => $identifier,
                'UserPoolId' => $this->poolId,
                'UserAttributes' => $this->formatAttributes($attributes)
            ]);

            return true;
        } catch (AwsException $e) {
            throw new ClientException((string) $e->getAwsErrorMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @inheritDoc
     *
     * @see https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminEnableUser.html
     */
    public function enableUser(string $identifier): bool
    {
        try {
            $this->cognitoClient->adminEnableUser([
                'Username' => $identifier,
                'UserPoolId' => $this->poolId,
            ]);

            return true;
        } catch (AwsException $e) {
            throw new ClientException((string) $e->getAwsErrorMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @inheritDoc
     *
     * @see https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminDisableUser.html
     */
    public function disableUser(string $identifier): bool
    {
        try {
            $this->cognitoClient->adminDisableUser([
                'Username' => $identifier,
                'UserPoolId' => $this->poolId,
            ]);

            return true;
        } catch (AwsException $e) {
            throw new ClientException((string) $e->getAwsErrorMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @inheritDoc
     *
     * @see https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminDeleteUser.html
     */
    public function deleteUser(string $identifier): bool
    {
        try {
            $this->cognitoClient->adminDeleteUser([
                'Username' => $identifier,
                'UserPoolId' => $this->poolId,
            ]);

            return true;
        } catch (AwsException $e) {
            throw new ClientException((string) $e->getAwsErrorMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @inheritDoc
     *
     * @see https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminGetUser.html
     */
    public function getUserByIdentifier(string $identifier): ResourceOwnerInterface
    {
        try {
            $response = $this->cognitoClient->adminGetUser([
                'UserPoolId' => $this->poolId,
                'Username' => $identifier
            ]);

            $attributes = CognitoUser::prepareAwsResponse($response->toArray());

            return $this->createResourceOwner($attributes);
        } catch (AwsException $e) {
            throw new ClientException((string) $e->getAwsErrorMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @inheritDoc
     */
    public function decodeToken(string $token): array
    {
        try {
            $keySet = $this->getJwtWebKeys();

            JWT::$leeway = self::$leeway;

            $tokenClaims = (array) JWT::decode($token, $keySet);

            $this->validateTokenClaims($tokenClaims);

            return $tokenClaims;
        } catch (\Exception $e) {
            throw new InvalidTokenException($e->getMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @param array<string, mixed> $tokenClaims
     *
     * @throws InvalidTokenException when claims aren't valid and not to be trusted.
     */
    public function validateTokenClaims(array $tokenClaims): void
    {
        # Additional checks per AWS requirements to verify tokens.
        # https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-tokens-verifying-a-jwt.html
        if (!isset($tokenClaims['token_use']) || !in_array($tokenClaims['token_use'], ['id', 'access'])) {
            throw new InvalidTokenException('"token_use" invalid');
        }

        if (!isset($tokenClaims['iss']) || $tokenClaims['iss'] !== $this->getIssuer()) {
            throw new InvalidTokenException('"iss" invalid');
        }

        # Only applied to Id tokens.
        if ($tokenClaims['token_use'] === 'id') {
            if (!isset($tokenClaims['aud']) || $tokenClaims['aud'] !== $this->clientId) {
                throw new InvalidTokenException('"aud" invalid');
            }
        }
    }

    /**
     * @inheritDoc
     */
    public function getResourceOwner(AccessTokenInterface $token): ResourceOwnerInterface
    {
        // If the ID token is not null, use to build the resource owner.
        // Otherwise, use the claims from the access token.
        $idToken = $token->getIdToken();

        if ($idToken !== null && $idToken !== '') {
            $tokenClaims = $this->decodeToken($idToken);
        } else {
            $tokenClaims = $this->decodeToken($token->getToken());
        }

        return $this->createResourceOwner($tokenClaims);
    }

    /**
     * @inheritDoc
     *
     * @see https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminInitiateAuth.html
     */
    public function refreshTokens(string $refreshToken, string $identifier): AccessTokenInterface
    {
        try {
            $response = $this->cognitoClient->adminInitiateAuth([
                'AuthFlow' => 'REFRESH_TOKEN_AUTH',
                'AuthParameters' => [
                    'REFRESH_TOKEN' => $refreshToken,
                    'SECRET_HASH' => $this->cognitoSecretHash($identifier),
                ],
                'ClientId' => $this->clientId,
                'UserPoolId' => $this->poolId,
            ]);

            // The response does not contain the refresh token as part of the response.
            // Add the old refresh token here.
            if (isset($response['AuthenticationResult'])) {
                if (!isset($response['AuthenticationResult']['RefreshToken'])) {
                    $response['AuthenticationResult']['RefreshToken'] = $refreshToken;
                }
            }

            return $this->handleAuthResponse($response->toArray());
        } catch (AwsException $e) {
            throw new ClientException((string) $e->getAwsErrorMessage(), (int) $e->getCode(), $e);
        }
    }

    /**
     * @param ArrayAccess<string, Key>|null $keys
     */
    public function setJwtWebKeys(?ArrayAccess $keys): void
    {
        $this->jwtWebKeys = $keys;
    }

    /**
     * @return ArrayAccess<string, Key>
     *
     * @throws ClientExceptionInterface
     * @throws \JsonException
     */
    public function getJwtWebKeys(): ArrayAccess
    {
        if (empty($this->jwtWebKeys)) {
            $this->jwtWebKeys = $this->downloadJwtWebKeys();
        }

        return $this->jwtWebKeys;
    }

    public function setHttpClient(ClientInterface $httpClient): void
    {
        $this->httpClient = $httpClient;
    }

    public function getHttpClient(): ClientInterface
    {
        if (is_null($this->httpClient)) {
            $this->httpClient = new HttpClient();
        }

        return $this->httpClient;
    }

    public function setCache(?CacheItemPoolInterface $cache): void
    {
        $this->cache = $cache;
    }

    public function getCache(): ?CacheItemPoolInterface
    {
        return $this->cache;
    }

    /**
     * Tune how the cached JWKS behaves. Only has an effect when a cache pool has been provided.
     *
     * Calling this with no arguments keeps the safe defaults. Both are worth understanding before
     * overriding:
     *
     * - $expiresAfter — seconds before a cached JWKS is re-fetched. Passing null hands the
     *   decision to the pool's own default lifetime, which for some implementations means the
     *   entry never expires. See {@see self::DEFAULT_JWKS_CACHE_TTL} for why that matters.
     * - $rateLimit — caps JWKS re-fetches at 10/minute. A cache miss is driven by the key id in
     *   the incoming token, which is attacker-controlled, so leaving this off lets a stream of
     *   tokens bearing unknown key ids turn into a stream of outbound calls to Cognito. The
     *   trade-off is that once the budget is spent, tokens with an unrecognised key id are
     *   rejected until the window clears.
     */
    public function setCacheOptions(
        ?int $expiresAfter = self::DEFAULT_JWKS_CACHE_TTL,
        bool $rateLimit = true
    ): void {
        $this->cacheExpiresAfter = $expiresAfter;
        $this->cacheRateLimit = $rateLimit;
    }

    /**
     * Set the only "iss" claim to accept, for when tokens aren't issued under the endpoint the
     * AWS client calls. The signing keys still come from that endpoint.
     *
     * @param string|null $issuer the whole claim, pool id included. Null restores the default.
     */
    public function setIssuer(?string $issuer): void
    {
        $this->issuer = $issuer;
    }

    /**
     * The "iss" claim a token must carry: by default the AWS client's endpoint, then the pool id.
     */
    public function getIssuer(): string
    {
        return $this->issuer ?? sprintf('%s/%s', $this->cognitoClient->getEndpoint(), $this->poolId);
    }

    /**
     * @return ArrayAccess<string, Key>
     *
     * @throws ClientExceptionInterface|\JsonException
     */
    protected function downloadJwtWebKeys(): ArrayAccess
    {
        $url = sprintf(
            '%s/%s/.well-known/jwks.json',
            $this->cognitoClient->getEndpoint(),
            $this->poolId
        );

        $factory = new HttpFactory();

        $cache = $this->getCache();

        if ($cache) {
            return new CachedKeySet(
                $url,
                $this->getHttpClient(),
                $factory,
                $cache,
                $this->cacheExpiresAfter,
                $this->cacheRateLimit
            );
        }

        $request = $factory->createRequest('GET', $url);

        $response = $this->getHttpClient()->sendRequest($request);

        $body = $response->getBody()->getContents();
        if (empty($body)) {
            return new ArrayObject();
        }

        $keys = json_decode($body, associative:true);

        if (JSON_ERROR_NONE !== json_last_error()) {
            throw new \JsonException(sprintf('Invalid JSON rules input: "%s".', json_last_error_msg()));
        }

        return new ArrayObject(JWK::parseKeySet($keys));
    }

    /**
     * Checks the name against the installed AWS SDK's model for AdminRespondToAuthChallenge, so the
     * accepted names follow the SDK rather than being copied here. PHPStan reads the same model for
     * the CognitoChallengeName alias (see phpstan-aws-types.php).
     *
     * @phpstan-assert CognitoChallengeName $challengeName
     * @psalm-assert non-empty-string $challengeName
     *
     * @throws ClientException when the SDK does not model the challenge name.
     */
    protected function assertSupportedChallengeName(string $challengeName): void
    {
        $names = $this->cognitoClient->getApi()
            ->getOperation('AdminRespondToAuthChallenge')
            ->getInput()
            ->getMember('ChallengeName')
            ->toArray()['enum'] ?? [];

        if (!in_array($challengeName, $names, true)) {
            throw new ClientException(sprintf("Unsupported challenge name '%s'", $challengeName));
        }
    }

    protected function cognitoSecretHash(string $identifier): string
    {
        return $this->hash($identifier . $this->clientId);
    }

    /**
     * Creates a HMAC from a string using the AWS client secret.
     */
    protected function hash(string $message): string
    {
        $hash = hash_hmac(
            'sha256',
            $message,
            $this->clientSecret,
            binary: true
        );

        return base64_encode($hash);
    }

    /**
     * Format attributes from [Key => Value] to a AWS compatible [['Name', 'Value'], ...] array.
     *
     * @param array<string, mixed> $attributes
     *
     * @return list<array{Name: string, Value: string}>
     */
    protected function formatAttributes(array $attributes): array
    {
        $userAttributes = [];

        foreach ($attributes as $key => $value) {
            $userAttributes[] = [
                'Name' => $key,
                'Value' => $this->formatAttributeValue($value),
            ];
        }

        return $userAttributes;
    }

    protected function formatAttributeValue(mixed $value): string
    {
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }

        if ($value instanceof \DateTimeInterface) {
            return $value->format('Y-m-d H:i:s e');
        }

        return (string) $value;
    }

    /**
     * @param array<string, mixed> $response
     *
     * @throws ClientException when an auth response format is malformed.
     * @throws ChallengeException when an auth response returns a challenge.
     */
    protected function handleAuthResponse(array $response): AccessTokenInterface
    {
        if (isset($response['AuthenticationResult'])) {
            return AccessToken::create($response['AuthenticationResult']);
        }

        if (isset($response['ChallengeName'])) {
            throw (new ChallengeException())
                ->setChallengeName($response['ChallengeName'])
                ->setParameters($response['ChallengeParameters'])
                ->setSession($response['Session']);
        }

        throw new ClientException('Invalid AdminInitiateAuth response');
    }
}
