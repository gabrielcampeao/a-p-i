import { Injectable, Logger } from '@nestjs/common';

export interface OutboundNotification {
  to: string;
  subject: string;
  reason: string;
  level?: number;
}

/**
 * Where a page actually goes.
 *
 * Email, SMS, Slack and push are integrations rather than backend concerns, and wiring a
 * vendor here would add credentials and an SDK without demonstrating anything new. This
 * implementation logs. A real provider replaces it by binding another class to this token;
 * throwing from send() is correct and wanted - it is what puts the job through retry and
 * dead-lettering.
 */
@Injectable()
export class NotificationTransport {
  private readonly logger = new Logger(NotificationTransport.name);

  send(message: OutboundNotification): Promise<void> {
    this.logger.log(
      // The recipient is logged because an operator debugging a missed page needs to know
      // who we tried; nothing secret is in this line.
      `Notification [${message.reason}${message.level ? ` L${message.level}` : ''}] to ${message.to}: ${message.subject}`,
    );
    return Promise.resolve();
  }
}
