import { SetMetadata } from '@nestjs/common';

export const ALLOW_API_KEY_KEY = 'auth:allowApiKey';

/**
 * Machine credentials are rejected everywhere by default. Only routes that explicitly
 * opt in - alert ingestion, and the incident endpoints an automation legitimately needs
 * - accept an API key, so a leaked ingestion key cannot wander into account management.
 */
export const AllowApiKey = () => SetMetadata(ALLOW_API_KEY_KEY, true);
