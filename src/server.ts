import type e = require("express");
import types = require("sequelize");

const express = require('express');
const { Sequelize } = require('sequelize');
const crypto = require('crypto');
require('dotenv').config();

const app: e.Application = express();
const port = 8000;

// OAuth2 configuration from .env
const CLIENT_ID = process.env.CLIENT_ID as string;
const CLIENT_SECRET = process.env.CLIENT_SECRET as string;
const AUTHORIZATION_URL = process.env.AUTHORIZATION_URL as string;
const TOKEN_URL = process.env.TOKEN_URL as string;
const CALLBACK_URL = process.env.CALLBACK_URL as string;

// install JSON middleware
app.use(express.json())

// install logging middleware
app.use((req,res,next)=>{
    next();
    console.log(`${req.ip} "${req.method} ${req.originalUrl} HTTP/${req.httpVersion}" ${res.statusCode}`);
});

// Simple in-memory state store (demo only)
const oauthStates = new Set<string>();

// instantiate ORM
const sequelize = new Sequelize('sqlite:rest.db');
// create Customer model by extending base class
class Customer extends types.Model { }
// Customer model definition
Customer.init({
  id: {
    type: types.DataTypes.INTEGER,
    autoIncrement: true,
    primaryKey: true,
  },
  name: {
    type: types.DataTypes.STRING,
    allowNull: false,
  }
}, {
  sequelize,
  modelName: 'Customer',
});
// create or update database
Customer.sync()

// Lightweight JWT utilities (no external deps)
function base64UrlDecode(input: string): string {
  input = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = input.length % 4;
  if (pad) input += '='.repeat(4 - pad);
  return Buffer.from(input, 'base64').toString('utf8');
}

function decodeJwt(token: string): { header: any; payload: any } | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [p0, p1, p2] = parts;
  if (!p0 || !p1 || !p2) return null;
  try {
    const header = JSON.parse(base64UrlDecode(p0));
    const payload = JSON.parse(base64UrlDecode(p1));
    return { header, payload };
  } catch {
    return null;
  }
}

function verifyHs256Signature(token: string, secret: string): boolean {
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const [p0, p1, p2] = parts;
  if (!p0 || !p1 || !p2) return false;
  const data = p0 + '.' + p1;
  const expected = crypto.createHmac('sha256', secret).update(data).digest('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return expected === p2;
}

// Auth middleware to protect /customer endpoints
function requireJwt(req: e.Request, res: e.Response, next: e.NextFunction) {
  const auth = req.headers['authorization'] || '';
  const [, token] = auth.split(' ');
  if (!token) return res.status(401).json({ error: 'Missing Bearer token' });

  const decoded = decodeJwt(token);
  if (!decoded) return res.status(401).json({ error: 'Invalid token format' });

  const { header, payload } = decoded;

  // Optional HS256 verification when possible (demo)
  if (header && header.alg === 'HS256' && CLIENT_SECRET) {
    if (!verifyHs256Signature(token, CLIENT_SECRET)) {
      return res.status(401).json({ error: 'Invalid token signature' });
    }
  }

  // exp check
  if (typeof payload.exp === 'number') {
    const now = Math.floor(Date.now() / 1000);
    if (payload.exp < now) return res.status(401).json({ error: 'Token expired' });
  }
  // audience check (if present)
  if (payload.aud && CLIENT_ID && payload.aud !== CLIENT_ID && !(Array.isArray(payload.aud) && payload.aud.includes(CLIENT_ID))) {
    return res.status(401).json({ error: 'Invalid audience' });
  }

  // attach claims
  (req as any).user = payload;
  next();
}

// OAuth2: start login
app.get('/auth/service/login', (req: e.Request, res: e.Response) => {
  if (!CLIENT_ID || !AUTHORIZATION_URL || !CALLBACK_URL) {
    return res.status(500).json({ error: 'OAuth2 not configured' });
  }
  const state = crypto.randomBytes(16).toString('hex');
  oauthStates.add(state);
  const url = new URL(AUTHORIZATION_URL);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', CLIENT_ID);
  url.searchParams.set('redirect_uri', CALLBACK_URL);
  url.searchParams.set('scope', 'openid profile email');
  url.searchParams.set('state', state);
  res.redirect(url.toString());
});

// OAuth2: callback -> exchange code for token
app.get('/auth/service/callback', async (req: e.Request, res: e.Response) => {
  try {
    const code = req.query.code as string | undefined;
    const state = req.query.state as string | undefined;
    if (!code || !state) return res.status(400).json({ error: 'Missing code/state' });
    if (!oauthStates.has(state)) return res.status(400).json({ error: 'Invalid state' });
    oauthStates.delete(state);

    if (!TOKEN_URL || !CLIENT_ID || !CLIENT_SECRET || !CALLBACK_URL) {
      return res.status(500).json({ error: 'OAuth2 not configured' });
    }

    const body = new URLSearchParams();
    body.set('grant_type', 'authorization_code');
    body.set('code', code);
    body.set('redirect_uri', CALLBACK_URL);
    // Use client_secret_post by default
    body.set('client_id', CLIENT_ID);
    body.set('client_secret', CLIENT_SECRET);

    const resp = await fetch(TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' },
      body,
    } as any);
    const data: any = await resp.json();
    if (!resp.ok) {
      return res.status(502).json({ error: 'Token endpoint error', details: data });
    }
    // Return tokens to client (demo)
    res.json({
      token_type: data?.token_type,
      access_token: data?.access_token,
      id_token: data?.id_token,
      expires_in: data?.expires_in,
      scope: data?.scope,
    });
  } catch (e:any) {
    res.status(500).json({ error: 'Callback failure', details: e?.message || String(e) });
  }
});

// define routes

app.get('/', (req: e.Request, res: e.Response) => {
  res.contentType('text/html')
  res.send(JSON.stringify(req.headers));
});

// Protect all /customer endpoints
app.use('/customer', requireJwt);

app.get('/customer', async (_req: e.Request, res: e.Response) => {
  res.type('json');
  res.send(await Customer.findAll());
  // or single-line res.json(await Customer.findAll());
});

app.get('/customer/:id', async (req: e.Request, res: e.Response) => {
  const id = req.params.id;
  const ret = await Customer.findByPk(id);
  if(ret==null) {
    // send an error status code
    res.sendStatus(404);
 } else {
    res.json(ret);
  }
});

app.post('/customer', async (req: e.Request, res: e.Response) => {
  const ret = await Customer.create({ name: req.body.name });
  res.status(201);
  res.json(ret);
});

app.put('/customer/:id', async (req: e.Request, res: e.Response) => {
  const id = req.params.id;
  const ret = await Customer.update({
    name: req.body.name
  }, {
    where: { id: id }
  });
  if(ret[0]) {
    res.json({success:true});
  } else {
    // Send a more elaborate error response
    res.status(404).json({success:false,code:404,error:"Not found"})
   }
});

app.delete('/customer/:id', async (req: e.Request, res: e.Response) => {
  const id = req.params.id;
  const ret = await Customer.destroy({
    where: { id: id }
  });
  if(ret) {
    res.sendStatus(204);
  } else {
    res.sendStatus(404);
  }
});

// start application
app.listen(port, () => {
  console.log(`Example app listening on port ${port}`);
});