import 'dotenv/config';
import app from './app.js';
import connectDB, { disconnectDB } from './config/db.js';

const PORT = Number(process.env.PORT) || 5000;
const NODE_ENV = process.env.NODE_ENV || 'development';

let server;

const shutdown = async (signal) => {
  console.log(`\n${signal} received. Shutting down TRINETRA Backend...`);
  try {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    await disconnectDB();
    process.exit(0);
  } catch (error) {
    console.error(`Error during shutdown: ${error.message}`);
    process.exit(1);
  }
};

const startServer = async () => {
  try {
    await connectDB();

    server = app.listen(PORT, () => {
      console.log(`TRINETRA Backend running in ${NODE_ENV} mode on http://localhost:${PORT}`);
    });

    server.on('error', async (error) => {
      console.error(`Server failed to start: ${error.message}`);
      await disconnectDB();
      process.exit(1);
    });
  } catch (error) {
    console.error(`Failed to connect to MongoDB Atlas: ${error.message}`);
    process.exit(1);
  }
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

startServer();
