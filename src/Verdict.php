<?php

declare(strict_types=1);

namespace TylerCaptcha;

/**
 * What to do with a submission. Only the decision is for the visitor: never send them the reasons, the score or
 * wouldAction() (a bot would read what gave it away). Same neutral message for a refusal, whatever the cause.
 */
final class Verdict
{
    public const ALLOW = 'allow';
    public const CHALLENGE = 'challenge';
    public const BLOCK = 'block';

    /** @var string allow | challenge | block */
    private $decision;
    /** @var string|null why there is no verdict of Tyler: missing_token, token_already_used, unreachable… */
    private $error;
    /** @var array<string, mixed> */
    private $answer;
    /** @var bool */
    private $unavailable;

    /** @param array<string, mixed> $answer */
    private function __construct(string $decision, ?string $error, array $answer, bool $unavailable = false)
    {
        $this->decision = $decision;
        $this->error = $error;
        $this->answer = $answer;
        $this->unavailable = $unavailable;
    }

    /** @param array<string, mixed> $answer a successful answer of /api/verify */
    public static function fromAnswer(array $answer): self
    {
        $action = $answer['action'] ?? null;
        // An action this version does not know: let through, like an outage, rather than refuse everyone
        $decision = in_array($action, [self::CHALLENGE, self::BLOCK], true) ? $action : self::ALLOW;
        return new self($decision, null, $answer);
    }

    public static function invalidToken(string $error, bool $strict): self
    {
        return new self($strict ? self::BLOCK : self::ALLOW, $error, []);
    }

    public static function unavailable(string $error): self
    {
        return new self(self::ALLOW, $error, [], true);
    }

    /** allow, challenge or block. */
    public function decision(): string
    {
        return $this->decision;
    }

    /** Process the request. */
    public function isAllowed(): bool
    {
        return $this->decision === self::ALLOW;
    }

    /**
     * Tyler hesitates: offer the challenge (answer HTTP 409 {"challenge": true}, see the guide), or another check,
     * or refuse. A proof of the challenge, sent back with a new token, turns it into allow.
     */
    public function needsChallenge(): bool
    {
        return $this->decision === self::CHALLENGE;
    }

    /** Refuse (HTTP 403), with a neutral message. */
    public function isBlocked(): bool
    {
        return $this->decision === self::BLOCK;
    }

    /** For your logs: why there is no verdict of Tyler (missing_token, token_already_used, unreachable…). */
    public function error(): ?string
    {
        return $this->error;
    }

    /** Tyler could not be reached, or did not answer with a verdict: the request was let through. */
    public function isUnavailable(): bool
    {
        return $this->unavailable;
    }

    /** The plan's quota is used up for the month: the submission was let through without being checked. */
    public function isQuotaExceeded(): bool
    {
        return ($this->answer['status'] ?? null) === 'quota_exceeded';
    }

    /** observe or enforce, the setting of this form in the console; null without a verdict. */
    public function mode(): ?string
    {
        return is_string($this->answer['mode'] ?? null) ? $this->answer['mode'] : null;
    }

    /**
     * Can Tyler refuse this form? false in observation, with the test key, and when the site decides from the score.
     * Null without a verdict. Useful to know whether a missing token should be refused (the 'strict' option).
     */
    public function isEnforced(): ?bool
    {
        if ($this->mode() === null) {
            return null;
        }
        return $this->mode() === 'enforce' && empty($this->answer['test'])
            && ($this->answer['decision'] ?? null) !== 'score_only';
    }

    /** The test key verified this token: it never blocks. */
    public function isTest(): bool
    {
        return !empty($this->answer['test']);
    }

    /** Signed reference of this verification, for loginResult() within 10 minutes. */
    public function ref(): ?string
    {
        return is_string($this->answer['ref'] ?? null) ? $this->answer['ref'] : null;
    }

    /**
     * Reference of the visit (8 characters): the only field you may show a refused visitor, who gives it to you
     * when contacting you; you find the visit in the console with it. Null without a verdict of Tyler.
     */
    public function reference(): ?string
    {
        $value = $this->answer['reference'] ?? null;
        return is_string($value) && preg_match('/^[0-9a-f]{8}$/D', $value) ? $value : null;
    }

    /** The decision Tyler would take with protection on: for your logs during observation, never for the visitor. */
    public function wouldAction(): ?string
    {
        return is_string($this->answer['would_action'] ?? null) ? $this->answer['would_action'] : null;
    }

    /** Risk score, 0 (human) to 100 (automated): trusted accounts only, null otherwise. Never for the visitor. */
    public function score(): ?int
    {
        return is_int($this->answer['score'] ?? null) ? $this->answer['score'] : null;
    }

    /** @return list<string> families of the signals that weighed, for your logs only */
    public function reasons(): array
    {
        return array_values(array_filter((array) ($this->answer['reasons'] ?? []), 'is_string'));
    }

    /** true when a challenge proof was sent and is valid, null when none was sent. */
    public function challengePassed(): ?bool
    {
        return isset($this->answer['challenge_passed']) ? (bool) $this->answer['challenge_passed'] : null;
    }

    /** @return array<string, mixed> Tyler's answer as received (empty without one). Never for the visitor. */
    public function raw(): array
    {
        return $this->answer;
    }
}
