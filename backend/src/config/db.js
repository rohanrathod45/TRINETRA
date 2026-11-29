import mongoose from 'mongoose';

/**
 * Connects the Express backend to MongoDB Atlas using Mongoose.
 * Note: Intentionally not invoked in Module 1; will be enabled in Module 2.
 */
const connectDB = async () => {
  const mongoUri = process.env.MONGO_URI;

  if (!mongoUri) {
    throw new Error('MONGO_URI is not defined in environment variables.');
  }

  const connection = await mongoose.connect(mongoUri);
  console.log(`MongoDB connected: ${connection.connection.host}`);
  return connection;
};

export default connectDB;
