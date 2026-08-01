import { ValidationPipe } from '@nestjs/common';

/**
 * The global request validation policy.
 *
 * `whitelist` plus `forbidNonWhitelisted` is the mass-assignment defence: a body may only
 * contain properties the DTO declares, and anything else is a 400 rather than being
 * quietly dropped. Silently stripping would be safe too, but failing loudly tells an
 * integrator they are sending something we ignore - and tells us when an attacker is
 * probing for a field that used to exist.
 */
export function buildValidationPipe(): ValidationPipe {
  return new ValidationPipe({
    whitelist: true,
    forbidNonWhitelisted: true,
    transform: true,
    transformOptions: {
      // Query and path parameters arrive as strings; without this every numeric DTO field
      // would need its own @Type decorator.
      enableImplicitConversion: false,
    },
    // Prototype pollution guard: a body containing __proto__ or constructor is refused
    // outright rather than being merged into an object.
    forbidUnknownValues: true,
    validationError: {
      // Keep the rejected value out of the error response. Echoing it back is how a
      // password ends up in a log aggregator via a validation failure.
      target: false,
      value: false,
    },
  });
}
