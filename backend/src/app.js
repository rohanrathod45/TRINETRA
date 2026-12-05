import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import healthRoutes from './routes/health.routes.js';
import authRoutes from './routes/auth.routes.js';
import dashboardRoutes from './routes/dashboard.routes.js';
import threatRoutes from './routes/threat.routes.js';
import indicatorRoutes from './routes/indicator.routes.js';
import alertRoutes from './routes/alert.routes.js';
import reportRoutes from './routes/report.routes.js';
import intelRoutes from './routes/intel.routes.js';
import analysisRoutes from './routes/analysis.routes.js';
import networkRoutes from './routes/network.routes.js';
import correlationRoutes from './routes/correlation.routes.js';
import predictionRoutes from './routes/prediction.routes.js';
import graphRoutes from './routes/graph.routes.js';
import auditRoutes from './routes/audit.routes.js';
import { errorHandler, notFoundHandler } from './middleware/error.middleware.js';
import { apiLimiter } from './middleware/security.middleware.js';
import { rejectNoSqlOperatorKeys } from './middleware/validate.middleware.js';

const app = express();

// Security HTTP headers (protects against common web vulnerabilities)
app.use(helmet());

// Cross-Origin Resource Sharing configuration supporting comma-separated origins for local & cloud deploys
const allowedOrigins = (process.env.CLIENT_URL || 'http://localhost:5173')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin || allowedOrigins.includes(origin) || allowedOrigins.includes('*')) {
        return callback(null, true);
      }
      return callback(new Error(`Origin ${origin} blocked by CORS policy`));
    },
    credentials: true,
  })
);

// Built-in body parsers for JSON and form payloads
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));

// Reject $-prefixed or dotted NoSQL query operator keys across requests
app.use(rejectNoSqlOperatorKeys);

// Rate limiting across all versioned API routes
app.use('/api/v1', apiLimiter);

// API Routes
app.use('/health', healthRoutes);
app.use('/api/v1/auth', authRoutes);
app.use('/api/v1/dashboard', dashboardRoutes);
app.use('/api/v1/threats', threatRoutes);
app.use('/api/v1/indicators', indicatorRoutes);
app.use('/api/v1/alerts', alertRoutes);
app.use('/api/v1/reports', reportRoutes);
app.use('/api/v1/intel', intelRoutes);
app.use('/api/v1/analysis', analysisRoutes);
app.use('/api/v1/network', networkRoutes);
app.use('/api/v1/correlation', correlationRoutes);
app.use('/api/v1/predictions', predictionRoutes);
app.use('/api/v1/graph', graphRoutes);
app.use('/api/v1/audit', auditRoutes);

// 404 & Centralized Error Handling Middleware
app.use(notFoundHandler);
app.use(errorHandler);

export default app;
