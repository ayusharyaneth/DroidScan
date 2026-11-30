import { describe, expect, it, vi } from 'vitest';
import { createLogger, registerSecret } from '../src/logger';

describe('logger secret redaction', () => {
  it('redacts registered secrets from log output', () => {
    const token = '123456789:AAFakeSecretTokenValueForTest';
    const vtKey = 'vt-secret-key-abcdef0123456789';
    registerSecret(token);
    registerSecret(vtKey);

    const writeSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    try {
      const log = createLogger('info');
      log.info('test.redaction', {
        url: `https://api.telegram.org/file/bot${token}/documents/app.apk`,
        key: vtKey,
      });
      expect(writeSpy).toHaveBeenCalledTimes(1);
      const line = String(writeSpy.mock.calls[0]![0]);
      expect(line).not.toContain(token);
      expect(line).not.toContain(vtKey);
      expect(line).toContain('[REDACTED]');
    } finally {
      writeSpy.mockRestore();
    }
  });
});
