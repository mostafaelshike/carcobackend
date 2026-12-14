const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const dotenv = require('dotenv');
const helmet = require('helmet');
const multer = require('multer');
const crypto = require('crypto');
const { notFound, errorHandler } = require('./middleware/error');
const { apiLimiter, storageMode, getRedisPolicy } = require('./middleware/rateLimit');

dotenv.config();

const app = express();

if (process.env.TRUST_PROXY === '1') {
  app.set('trust proxy', 1);
} else {
  app.set('trust proxy', false);
}

app.disable('x-powered-by');
app.use(helmet());

app.use((req, res, next) => {
  if (req.url.length > 2048) {
    return res.status(414).json({ message: 'عنوان الطلب طويل جداً' });
  }
  next();
});

function validatePayloadShape(value, depth = 0) {
  if (depth > 10) return false;
  if (Array.isArray(value)) {
    if (value.length > 100) return false;
    return value.every(item => validatePayloadShape(item, depth + 1));
  }
  if (value && typeof value === 'object') {
    if (Object.keys(value).length > 50) return false;
    return Object.values(value).every(item => validatePayloadShape(item, depth + 1));
  }
  return true;
}

const allowedOrigins = [
  ...(process.env.CORS_ORIGINS || '').split(','),
  'https://carcoweb.vercel.app',
  'https://carcodashbord.vercel.app'
]
  .map(origin => origin.trim())
  .filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    if (!origin) return callback(null, true);
    if (allowedOrigins.includes(origin)) return callback(null, true);
    if (process.env.NODE_ENV !== 'production' && /^http:\/\/(localhost|127\.0\.0\.1):\d+$/.test(origin)) {
      return callback(null, true);
    }
    return callback(new Error('CORS origin not allowed'));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'x-auth-token']
}));

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));
app.use((req, res, next) => {
  if (req.body !== undefined && !validatePayloadShape(req.body)) {
    return res.status(400).json({ message: 'بنية الطلب كبيرة جداً أو غير صالحة' });
  }
  next();
});
app.use('/api', apiLimiter);

app.get('/api/health/rate-limit', (req, res) => {
  const diagnosticToken = process.env.HEALTH_DIAGNOSTICS_TOKEN;
  const suppliedToken = req.headers['x-health-token'];
  const tokenMatches = typeof suppliedToken === 'string' &&
    suppliedToken.length === diagnosticToken?.length &&
    crypto.timingSafeEqual(Buffer.from(suppliedToken), Buffer.from(diagnosticToken));
  if (diagnosticToken && tokenMatches) {
    return res.status(200).json({
      redisConfigured: Boolean(process.env.REDIS_URL),
      storageMode: storageMode(),
      redisPolicy: getRedisPolicy()
    });
  }
  res.status(200).json({
    status: storageMode() === 'redis' ? 'ok' : 'degraded'
  });
});

app.get('/', (req, res) => {
  res.status(200).json({
    status: 'ok'
  });
});

const PORT = process.env.PORT || 8080;
const MONGO_URI = process.env.MONGO_URI;
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;

let dbConnectionPromise = null;

async function connectDatabase() {
  if (mongoose.connection.readyState === 1) return;
  if (!MONGO_URI) throw new Error('MONGO_URI is required');
  if (!dbConnectionPromise) {
    dbConnectionPromise = mongoose.connect(MONGO_URI, {
      maxPoolSize: 20,
      serverSelectionTimeoutMS: 10000,
      socketTimeoutMS: 45000
    }).catch(error => {
      dbConnectionPromise = null;
      throw error;
    });
  }
  await dbConnectionPromise;
}

if (!MONGO_URI) {
  console.error('Startup configuration error: MONGO_URI is required');
  if (require.main === module) process.exit(1);
}
if (!JWT_SECRET) {
  console.error('Startup configuration error: JWT_SECRET is required');
  if (require.main === module) process.exit(1);
}
if (!JWT_REFRESH_SECRET) {
  console.error('Startup configuration error: JWT_REFRESH_SECRET is required');
  if (require.main === module) process.exit(1);
}

app.use('/api', async (req, res, next) => {
  if (process.env.NODE_ENV === 'test') return next();
  try {
    await connectDatabase();
    next();
  } catch (error) {
    console.error('Database connection failed');
    res.status(503).json({ message: 'تعذر الاتصال بقاعدة البيانات حالياً' });
  }
});

app.use('/api/cars', require('./routers/cars'));
app.use('/api/carsuser', require('./routers/caruser'));
app.use('/api/orders', require('./routers/order'));
app.use('/api/users', require('./routers/user'));
app.use('/api/favorites', require('./routers/favorite'));

let server;

async function start() {
  await mongoose.connect(MONGO_URI, {
    maxPoolSize: 20,
    serverSelectionTimeoutMS: 10000,
    socketTimeoutMS: 45000
  });
  server = app.listen(PORT, '0.0.0.0', () => {
  });
}

app.use(notFound);
app.use((err, req, res, next) => {
  if (err?.code === 'RATE_LIMIT_STORAGE_UNAVAILABLE') {
    return res.status(503).json({ message: 'تعذر خدمة الحماية المؤقتة' });
  }
  if (err?.type === 'entity.too.large' || err?.status === 413) {
    return res.status(413).json({ message: 'حجم الطلب كبير جداً' });
  }
  if (err instanceof multer.MulterError) {
    return res.status(400).json({ message: err.code === 'LIMIT_FILE_SIZE' ? 'حجم الملف كبير جداً' : 'طلب رفع غير صالح' });
  }
  if (err?.message === 'نوع الملف غير مسموح') {
    return res.status(400).json({ message: err.message });
  }
  if (err?.message === 'CORS origin not allowed') {
    return res.status(403).json({ message: 'CORS policy: Origin not allowed' });
  }
  return errorHandler(err, req, res, next);
});

async function shutdown(signal) {
  if (server) {
    await new Promise(resolve => server.close(resolve));
  }
  await mongoose.disconnect();
  process.exit(0);
}

process.once('SIGINT', () => shutdown('SIGINT'));
process.once('SIGTERM', () => shutdown('SIGTERM'));

if (require.main === module) {
  start().catch(err => {
    console.error('Database startup failed');
    process.exit(1);
  });
}

const handler = (req, res) => app(req, res);
module.exports = handler;
module.exports.app = app;
module.exports.start = start;