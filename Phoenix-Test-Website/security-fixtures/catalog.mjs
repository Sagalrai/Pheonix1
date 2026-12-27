// Static-analysis-only examples. This file is never imported or executed by the shop.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { exec } from 'node:child_process';
import multer from 'multer';
import cors from 'cors';
import nodeSerializer from 'node-serialize';

const fixtureCredentials = { password: 'phoenix-training-only-9472' };
const unrestrictedUpload = multer();
const wildcardCors = cors({ origin: '*' });

function queryUser(db, username) {
  const sql = `SELECT id FROM users WHERE username = '${username}'`;
  return db.prepare(sql).get();
}

function renderComment(element, req) {
  element.innerHTML = req.body.comment;
}

function runReport(req) {
  exec(req.query.report);
}

function readDocument(req) {
  return fs.readFile(req.params.document, 'utf8');
}

function fetchPreview(req) {
  return fetch(req.query.previewUrl);
}

function decodeLegacyRecord(req) {
  return nodeSerializer.unserialize(req.body.record);
}

function checkFixturePassword(req) {
  return req.body.password === 'phoenix-fixture-only';
}

function loadOrder(orderDb, req) {
  return orderDb.findById(req.params.id);
}

function returnUser(res, user) {
  return res.json({ username: user.username, password_hash: user.password_hash });
}

function setFixtureSession(response) {
  response.setHeader('Set-Cookie', 'sid=fixture; SameSite=None');
}

function registerUnthrottledRoute(router, handler) {
  router.post('/fixture-only', handler);
}

function disableContentSecurityPolicy(helmet) {
  return helmet({ contentSecurityPolicy: false });
}

function applyAllRequestFields(user, req) {
  return Object.assign(user, req.body);
}

async function exposeErrorMessage(res, operation) {
  try {
    return await operation();
  } catch (error) {
    return res.status(500).send(error.message);
  }
}

function parseQuantityWithoutBounds(req) {
  return Number(req.body.quantity);
}

function useWeakDigest(value) {
  return crypto.createHash('md5').update(value).digest('hex');
}
