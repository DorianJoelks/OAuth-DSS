'use strict';

const { startLabServer } = require('../_shared/lab-server');
const flowConfig = require('./flow-config');

startLabServer({
  labDir: __dirname,
  flowConfig,
  defaultPort: 3003,
});
