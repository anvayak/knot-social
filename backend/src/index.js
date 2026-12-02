import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { ApolloServer } from '@apollo/server';
import { expressMiddleware } from '@apollo/server/express4';
import { connectDB } from './config/db.js';
import typeDefs from './graphql/typeDefs.js';
import resolvers from './graphql/resolvers.js';
import { getUserFromReq } from './utils/auth.js';
import { securityPipeline, resetSecurityState } from './security/pipeline.js';
import { loadBlocks, resetBlocks } from './security/blocklist.js';

if (!process.env.JWT_SECRET) throw new Error('JWT_SECRET missing in .env');

const isProd = process.env.NODE_ENV === 'production';
const app = express();

// Security headers. CSP is relaxed in dev so the Apollo Sandbox page loads.
app.use(helmet({ contentSecurityPolicy: isProd ? undefined : false }));
// CLIENT_URL may hold several addresses separated by commas (for example localhost and a LAN address)
const origins = (process.env.CLIENT_URL || '').split(',').map((o) => o.trim()).filter(Boolean);
// Behind a reverse proxy, set TRUST_PROXY=true so req.ip is the real client address (X-Forwarded-For)
if (process.env.TRUST_PROXY === 'true') app.set('trust proxy', 1);
app.use(
  cors({
    origin: (origin, cb) => {
      // no Origin header: curl, Postman, server-to-server
      if (!origin || origins.includes(origin)) return cb(null, true);
      // development only: any localhost / private-LAN origin on any port. Next.js moves to
      // :3001 when :3000 is busy, and a laptop's LAN address changes with every network.
      const lan = /^http:\/\/(localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+):\d+$/;
      return cb(null, !isProd && lan.test(origin));
    },
    credentials: true,
    exposedHeaders: ['X-Risk-Score', 'X-Risk-Decision'],
  })
);
app.use(express.json({ limit: '100kb' })); // body size limit (basic DoS protection)

const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: !isProd, // hide the schema in production
  includeStacktraceInErrorResponses: !isProd, // never leak stack traces in production
});

await server.start();
await connectDB();
// In development every restart starts clean: a block left over from earlier testing would lock you out
// of your own demo. Set PERSIST_BLOCKS=true to keep blocks across restarts.
if (!isProd && process.env.PERSIST_BLOCKS !== 'true') {
  resetBlocks();
  console.log('Security: development start, old IP blocks cleared');
} else {
  await loadBlocks();
}

// Dev only: clear blocks and rate limits so you can keep testing from your own IP
if (!isProd) {
  app.post('/dev/security/reset', (req, res) => {
    resetSecurityState();
    res.json({ ok: true });
  });
}

app.use(
  '/graphql',
  securityPipeline, // <-- all Day 2/3 security checks plug in here
  expressMiddleware(server, {
    context: async ({ req }) => ({ user: await getUserFromReq(req), ip: req.ip }),
  })
);

const port = process.env.PORT || 4000;
const httpServer = app.listen(port, () => console.log(`GraphQL ready at http://localhost:${port}/graphql`));
httpServer.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`\nPort ${port} is already in use: an old backend is still running.\nClose the other terminal, or run: taskkill /IM node.exe /F\n`);
    process.exit(1);
  }
  throw err;
});
