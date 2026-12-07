<?php

declare(strict_types=1);

namespace TylerCaptcha;

/** A mistake in the setup (empty secret, missing site key, no HTTP transport), never caused by a visitor. */
final class ConfigurationException extends \LogicException
{
}
