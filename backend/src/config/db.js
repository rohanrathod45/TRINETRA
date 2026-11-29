import dns from 'node:dns';
import mongoose from 'mongoose';

const READY_STATES = {
  0: 'disconnected',
  1: 'connected',
  2: 'connecting',
  3: 'disconnecting',
};

let listenersRegistered = false;

/**
 * Returns the current Mongoose connection state as a human-readable string.
 */
export const getDBStatus = () => READY_STATES[mongoose.connection.readyState] || 'unknown';

/**
 * Connects the Express backend to MongoDB Atlas using Mongoose.
 */
export const connectDB = async () => {
  const mongoUri = process.env.MONGO_URI?.trim();

  if (!mongoUri) {
    throw new Error('MONGO_URI is not defined in backend/.env.');
  }

  if (
    mongoUri.includes('<db_password>') ||
    mongoUri.includes('<password>') ||
    mongoUri.includes('<username>') ||
    mongoUri.includes('<cluster-url>')
  ) {
    throw new Error('MONGO_URI still contains placeholder text. Replace it with your real MongoDB Atlas credentials.');
  }

  // On some Windows/hotspot setups, Node's c-ares DNS defaults to 127.0.0.1, causing querySrv ECONNREFUSED.
  const currentDnsServers = dns.getServers();
  const onlyLoopbackDns =
    currentDnsServers.length === 0 ||
    currentDnsServers.every((ip) => ip === '127.0.0.1' || ip === '::1');

  if (onlyLoopbackDns && mongoUri.startsWith('mongodb+srv://')) {
    dns.setServers(['8.8.8.8', '1.1.1.1']);
  }

  if (!listenersRegistered) {
    mongoose.connection.on('error', (error) => {
      console.error(`MongoDB runtime error: ${error.message}`);
    });

    mongoose.connection.on('disconnected', () => {
      console.warn('MongoDB disconnected.');
    });

    listenersRegistered = true;
  }

  const connection = await mongoose.connect(mongoUri, {
    serverSelectionTimeoutMS: 10000,
  });

  console.log(`MongoDB connected: ${connection.connection.host} (db: ${connection.connection.name})`);
  return connection;
};

/**
 * Gracefully closes the active MongoDB connection if open.
 */
export const disconnectDB = async () => {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.connection.close();
  }
};

export default connectDB;
