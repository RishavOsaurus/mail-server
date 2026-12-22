'use strict';
const nodemailer = require('nodemailer');
const { createHandler } = require('../lib/handler');

let transport;
const getTransport = (env) => transport || (transport = nodemailer.createTransport({
  host: 'smtp.gmail.com',
  port: 465,
  secure: true,
  auth: { user: env.GMAIL_USER, pass: env.GMAIL_APP_PASSWORD },
  connectionTimeout: 8000,
  socketTimeout: 8000,
}));

module.exports = createHandler({ env: process.env, getTransport });
