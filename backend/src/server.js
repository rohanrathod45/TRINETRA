import 'dotenv/config';
import app from './app.js';

const PORT = Number(process.env.PORT) || 5000;
const NODE_ENV = process.env.NODE_ENV || 'development';

// Note: MongoDB connection (src/config/db.js) is intentionally not called in Module 1.
const server = app.listen(PORT, () => {
  console.log(`TRINETRA Backend running in ${NODE_ENV} mode on http://localhost:${PORT}`);
});

server.on('error', (error) => {
  console.error(`Server failed to start: ${error.message}`);
  process.exit(1);
});
