const express = require('express');
const expressWs = require('express-ws');
const cors = require('cors');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3');
const { v4: uuidv4 } = require('uuid');
const { Kafka } = require('kafkajs');
require('dotenv').config();

const app = express();
expressWs(app);

// Security middleware
app.use(helmet());
app.use(cors({
  origin: process.env.ALLOWED_ORIGINS || '*',
  credentials: true
}));

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Environment variables
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-key-change-in-production';
const DB_PATH = process.env.DB_PATH || './monitoring.db';

// Database initialization
const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) console.error('Database error:', err);
  else console.log('SQLite database connected');
});

// Initialize database tables
const initDatabase = () => {
  db.serialize(() => {
    // Users table
    db.run(`CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      last_login DATETIME
    )`);

    // Anomalies table
    db.run(`CREATE TABLE IF NOT EXISTS anomalies (
      id TEXT PRIMARY KEY,
      sensor_id TEXT NOT NULL,
      infrastructure_type TEXT,
      location TEXT,
      timestamp DATETIME NOT NULL,
      temperature REAL,
      pressure REAL,
      vibration REAL,
      flow_rate REAL,
      anomaly_score REAL,
      severity TEXT,
      anomaly_type TEXT,
      correlation_id TEXT,
      processed BOOLEAN DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // System health table
    db.run(`CREATE TABLE IF NOT EXISTS system_health (
      id TEXT PRIMARY KEY,
      sensor_id TEXT,
      status TEXT,
      last_reading DATETIME,
      reading_count INTEGER DEFAULT 0,
      error_count INTEGER DEFAULT 0,
      uptime_percent REAL DEFAULT 100.0,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Create indices for performance
    db.run(`CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp ON anomalies(timestamp DESC)`);
    db.run(`CREATE INDEX IF NOT EXISTS idx_anomalies_severity ON anomalies(severity)`);
    db.run(`CREATE INDEX IF NOT EXISTS idx_system_health_sensor ON system_health(sensor_id)`);

    console.log('Database tables initialized');
  });
};

// Kafka consumer for anomaly stream
let kafkaConsumer;
const initKafkaConsumer = async () => {
  const kafka = new Kafka({
    clientId: 'monitoring-api',
    brokers: ['localhost:9092']
  });

  kafkaConsumer = kafka.consumer({ groupId: 'monitoring-api-group' });
  
  try {
    await kafkaConsumer.connect();
    await kafkaConsumer.subscribe({ topic: 'anomalies', fromBeginning: false });
    
    let messageCount = 0;
    await kafkaConsumer.run({
      eachMessage: async ({ topic, partition, message }) => {
        try {
          const anomaly = JSON.parse(message.value.toString());
          
          // Store anomaly in database
          const anomalyId = uuidv4();
          db.run(`
            INSERT INTO anomalies (id, sensor_id, infrastructure_type, location, timestamp, 
                                  temperature, pressure, vibration, flow_rate, anomaly_score, 
                                  severity, anomaly_type, correlation_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `, [
            anomalyId,
            anomaly.sensor_id,
            anomaly.infrastructure_type,
            anomaly.location,
            anomaly.timestamp,
            anomaly.readings.temperature,
            anomaly.readings.pressure,
            anomaly.readings.vibration,
            anomaly.readings.flow_rate,
            anomaly.anomaly_score,
            anomaly.severity,
            anomaly.anomaly_type,
            anomaly.correlation_id
          ], (err) => {
            if (err) console.error('DB insert error:', err);
          });

          // Broadcast to WebSocket clients
          broadcastToClients({
            type: 'ANOMALY_ALERT',
            data: anomaly
          });

          messageCount++;
          if (messageCount % 100 === 0) {
            console.log(`Processed ${messageCount} anomalies`);
          }
        } catch (error) {
          console.error('Error processing Kafka message:', error);
        }
      }
    });

    console.log('Kafka consumer connected and listening for anomalies');
  } catch (error) {
    console.error('Kafka consumer initialization error:', error);
  }
};

// WebSocket management
let wsClients = new Set();

const broadcastToClients = (message) => {
  wsClients.forEach(client => {
    if (client.readyState === client.OPEN) {
      client.send(JSON.stringify(message));
    }
  });
};

// Authentication middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
};

// REST ENDPOINTS

// Public endpoints
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const userId = uuidv4();

    db.run(`
      INSERT INTO users (id, username, email, password)
      VALUES (?, ?, ?, ?)
    `, [userId, username, email, hashedPassword], (err) => {
      if (err) {
        return res.status(400).json({ error: 'Username or email already exists' });
      }

      const token = jwt.sign({ id: userId, username }, JWT_SECRET, { expiresIn: '24h' });
      res.json({ 
        message: 'User registered successfully',
        token,
        userId 
      });
    });
  } catch (error) {
    res.status(500).json({ error: 'Registration failed' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    db.get('SELECT * FROM users WHERE username = ?', [username], async (err, user) => {
      if (err || !user) {
        return res.status(401).json({ error: 'Invalid credentials' });
      }

      const validPassword = await bcrypt.compare(password, user.password);
      if (!validPassword) {
        return res.status(401).json({ error: 'Invalid credentials' });
      }

      // Update last login
      db.run('UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?', [user.id]);

      const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '24h' });
      res.json({ 
        message: 'Login successful',
        token,
        userId: user.id 
      });
    });
  } catch (error) {
    res.status(500).json({ error: 'Login failed' });
  }
});

// Protected endpoints
app.get('/api/live-data', authenticateToken, (req, res) => {
  // Get latest sensor readings from database
  db.all(`
    SELECT DISTINCT 
      sensor_id, 
      MAX(timestamp) as latest_timestamp,
      (SELECT temperature FROM anomalies a2 WHERE a2.sensor_id = a1.sensor_id ORDER BY timestamp DESC LIMIT 1) as temperature,
      (SELECT pressure FROM anomalies a2 WHERE a2.sensor_id = a1.sensor_id ORDER BY timestamp DESC LIMIT 1) as pressure,
      (SELECT vibration FROM anomalies a2 WHERE a2.sensor_id = a1.sensor_id ORDER BY timestamp DESC LIMIT 1) as vibration,
      (SELECT flow_rate FROM anomalies a2 WHERE a2.sensor_id = a1.sensor_id ORDER BY timestamp DESC LIMIT 1) as flow_rate
    FROM anomalies a1
    GROUP BY sensor_id
    LIMIT 100
  `, (err, rows) => {
    if (err) {
      return res.status(500).json({ error: 'Failed to fetch data' });
    }
    res.json({ data: rows || [] });
  });
});

app.get('/api/anomalies', authenticateToken, (req, res) => {
  const limit = req.query.limit || 50;
  const offset = req.query.offset || 0;
  const severity = req.query.severity;

  let query = 'SELECT * FROM anomalies';
  const params = [];

  if (severity) {
    query += ' WHERE severity = ?';
    params.push(severity);
  }

  query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?';
  params.push(limit, offset);

  db.all(query, params, (err, rows) => {
    if (err) {
      return res.status(500).json({ error: 'Failed to fetch anomalies' });
    }
    res.json({ anomalies: rows || [] });
  });
});

app.get('/api/anomalies/stats', authenticateToken, (req, res) => {
  db.get(`
    SELECT 
      COUNT(*) as total_anomalies,
      SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) as critical_count,
      SUM(CASE WHEN severity = 'WARNING' THEN 1 ELSE 0 END) as warning_count,
      COUNT(DISTINCT sensor_id) as affected_sensors,
      AVG(anomaly_score) as avg_anomaly_score
    FROM anomalies
    WHERE timestamp > datetime('now', '-24 hours')
  `, (err, stats) => {
    if (err) {
      return res.status(500).json({ error: 'Failed to fetch statistics' });
    }
    res.json(stats);
  });
});

app.get('/api/system-health', authenticateToken, (req, res) => {
  db.all(`
    SELECT * FROM system_health
    ORDER BY updated_at DESC
    LIMIT 50
  `, (err, rows) => {
    if (err) {
      return res.status(500).json({ error: 'Failed to fetch system health' });
    }
    res.json({ health: rows || [] });
  });
});

app.get('/api/infrastructure/status', authenticateToken, (req, res) => {
  db.get(`
    SELECT 
      COUNT(DISTINCT CASE WHEN severity = 'CRITICAL' THEN sensor_id END) as critical_systems,
      COUNT(DISTINCT CASE WHEN severity = 'WARNING' THEN sensor_id END) as warning_systems,
      COUNT(DISTINCT CASE WHEN severity IS NULL THEN sensor_id END) as normal_systems
    FROM anomalies
    WHERE timestamp > datetime('now', '-1 hour')
  `, (err, status) => {
    if (err) {
      return res.status(500).json({ error: 'Failed to fetch infrastructure status' });
    }
    res.json(status);
  });
});

// WebSocket endpoint for real-time updates
app.ws('/api/realtime', (ws, req) => {
  // Verify token if needed
  const token = req.query.token;
  if (token) {
    try {
      jwt.verify(token, JWT_SECRET);
    } catch (err) {
      ws.close(1008, 'Unauthorized');
      return;
    }
  }

  wsClients.add(ws);
  console.log(`WebSocket client connected. Total clients: ${wsClients.size}`);

  // Send initial connection message
  ws.send(JSON.stringify({
    type: 'CONNECTION_ESTABLISHED',
    timestamp: new Date().toISOString(),
    message: 'Connected to real-time monitoring'
  }));

  ws.on('message', (msg) => {
    try {
      const data = JSON.parse(msg);
      // Handle client messages here
      console.log('Received from client:', data);
    } catch (error) {
      console.error('Error parsing WebSocket message:', error);
    }
  });

  ws.on('close', () => {
    wsClients.delete(ws);
    console.log(`WebSocket client disconnected. Total clients: ${wsClients.size}`);
  });

  ws.on('error', (error) => {
    console.error('WebSocket error:', error);
    wsClients.delete(ws);
  });
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ 
    status: 'healthy',
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    wsClients: wsClients.size
  });
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error('Request error:', err);
  res.status(500).json({ error: 'Internal server error' });
});

// Start server
initDatabase();

app.listen(PORT, async () => {
  console.log(`\n=== Infrastructure Monitoring API ===`);
  console.log(`Server running on http://localhost:${PORT}`);
  console.log(`WebSocket endpoint: ws://localhost:${PORT}/api/realtime`);
  
  // Initialize Kafka consumer
  await initKafkaConsumer().catch(error => {
    console.error('Failed to initialize Kafka consumer:', error);
  });
});

// Graceful shutdown
process.on('SIGINT', () => {
  console.log('\nShutting down gracefully...');
  if (kafkaConsumer) {
    kafkaConsumer.disconnect();
  }
  db.close((err) => {
    if (err) console.error('Database close error:', err);
    process.exit(0);
  });
});

module.exports = app;
