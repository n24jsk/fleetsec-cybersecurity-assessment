'use strict';

require('dotenv').config();
const { createApp } = require('./app');
const { logger } = require('./logger');

const PORT = Number(process.env.PORT || 3000);

createApp()
  .then((app) => {
    app.listen(PORT, '0.0.0.0', () => {
      logger.info('FleetSec Telemetry API listening', { port: PORT, env: process.env.NODE_ENV || 'development' });
    });
  })
  .catch((err) => {
    logger.error('Failed to start FleetSec API', { error: err.message });
    process.exit(1);
  });
