import { createApp } from './app.js';
import { safeLog } from './logger.js';

const { app, config } = createApp();

app.listen(config.port, config.host, () => {
  safeLog('info', `PortalGuard backend API listening on http://${config.host}:${config.port}`, {
    threatIntelProvider: config.threatIntelProvider,
    corsOrigin: config.corsOrigin,
  });
});
