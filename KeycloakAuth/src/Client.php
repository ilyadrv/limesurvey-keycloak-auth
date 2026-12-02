<?php

namespace KeycloakAuth;

use Jumbojett\OpenIDConnectClient;
use Jumbojett\OpenIDConnectClientException;

final class Client extends OpenIDConnectClient
{
    public const STATE_PREFIX = 'KeycloakAuth.';

    public function __construct(string $issuer, string $id, string $secret, string $callback)
    {
        parent::__construct($issuer, $id, $secret);
        $this->setIssuerValidator(static fn ($claim) => $claim === $issuer);
        $this->setRedirectURL($callback);
        $this->setCodeChallengeMethod('S256');
        $this->addScope(['profile', 'email']);
        $this->setTimeout(10);
    }

    public function begin(): void
    {
        // authenticate() chooses between start and callback from request parameters.
        if (isset($_REQUEST['code']) || isset($_REQUEST['error'])) {
            throw new OpenIDConnectClientException('Unexpected login parameters.');
        }
        if (!in_array('S256', $this->getProviderConfigValue('code_challenge_methods_supported', []), true)) {
            throw new OpenIDConnectClientException('The realm must support S256.');
        }
        $_SESSION[__CLASS__] = ['expires' => time() + 600];
        $this->authenticate(); // Redirects to Keycloak.
    }

    public function finish(): object
    {
        $state = $_GET['state'] ?? null;
        if (!is_string($state) || $state !== $this->getState() || $state !== ($_REQUEST['state'] ?? null)) {
            throw new OpenIDConnectClientException('Unrecognized login state.');
        }
        try {
            if ($this->getSessionKey('expires') < time() || !is_string($_GET['code'] ?? null)
                || $_GET['code'] === '' || $_GET['code'] !== ($_REQUEST['code'] ?? null)) {
                throw new OpenIDConnectClientException('Expired or incomplete login.');
            }
            $nonce = $this->getNonce();
            $this->authenticate();
            $claims = $this->getVerifiedClaims();
            $multipleAudiences = is_array($claims->aud) && count($claims->aud) > 1;
            if (!is_string($nonce) || ($claims->nonce ?? null) !== $nonce || !is_int($claims->exp ?? null)
                || !is_int($claims->iat ?? null) || !is_string($claims->sub ?? null) || $claims->sub === ''
                || (($multipleAudiences || isset($claims->azp)) && ($claims->azp ?? null) !== $this->getClientID())) {
                throw new OpenIDConnectClientException('Incomplete or invalid ID token.');
            }
            $profile = $this->requestUserInfo();
            if (($profile->sub ?? null) !== $claims->sub) {
                throw new OpenIDConnectClientException('UserInfo subject mismatch.');
            }
            return $profile;
        } finally {
            unset($_SESSION[__CLASS__]);
        }
    }

    public function verifyJWTSignature(string $jwt): bool
    {
        $header = $this->decodeJWT($jwt);
        return ($header->alg ?? null) === 'RS256' && !isset($header->jwk) && parent::verifyJWTSignature($jwt);
    }

    protected function setState(string $state): string
    {
        return parent::setState(self::STATE_PREFIX . $state);
    }

    // Keep this plugin's login attempt separate from other OIDC clients in the same PHP session.
    protected function setSessionKey(string $key, $value)
    {
        $_SESSION[__CLASS__][$key] = $value;
    }

    protected function getSessionKey(string $key)
    {
        return $_SESSION[__CLASS__][$key] ?? null;
    }

    protected function unsetSessionKey(string $key)
    {
        unset($_SESSION[__CLASS__][$key]);
    }
}
