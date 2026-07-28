import { SetMetadata } from '@nestjs/common';

export const IS_PUBLIC_KEY = 'auth:public';

/**
 * Opts a route out of authentication. Authentication is global and deny-by-default, so
 * forgetting this decorator fails safe - the endpoint simply requires a token.
 */
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);
