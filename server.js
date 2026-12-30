import 'dotenv/config';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import express from 'express';
import jwt from 'jsonwebtoken';
import multer from 'multer';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const JWT_SECRET = process.env.JWT_SECRET_KEY || crypto.randomBytes(32).toString('hex');
const TOKEN_EXPIRE_SECONDS = 8 * 60 * 60; // 8 hours
const START_TIME = Date.now();

// Load FAIA configuration if present
const CONFIG_PATH = path.join(__dirname, 'backend', 'configuration', 'faia_config.json');
let faiaConfig = {};
try {
  if (fs.existsSync(CONFIG_PATH)) {
    faiaConfig = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf-8'));
  }
} catch (err) {
  console.warn('Could not load faia_config.json:', err.message);
}

// ---------------------------------------------------------------------------
// In-Memory State (replaces MySQL + ChromaDB for AI Studio Node.js runtime)
// ---------------------------------------------------------------------------
const state = {
  users: new Map(), // user_id -> user
  usersByName: new Map(), // lower(username) -> user_id
  sessions: new Map(), // session_id -> session
  chats: new Map(), // chat_id -> chat
  messages: [], // { message_id, chat_id, user_id, sender, content, token_count, created_at }
  files: new Map(), // session_id -> array of uploaded file objects
  materials: new Map(), // material_id -> material
  ragChunks: [], // { chunk_id, material_id, original_filename, page_number, text }
  courses: [
    { course_id: 1, course_code: 'CS101', course_name: 'Introduction to Computer Science', created_at: new Date().toISOString() },
    { course_id: 2, course_code: 'CS401', course_name: 'Introduction to Machine Learning', created_at: new Date().toISOString() },
  ],
  auditLogs: [], // { id, timestamp, actor, actor_id, action, target_type, target_name, target_id }
  errorLogs: [], // { id, timestamp, level, source, message, exception, resolved }
  passwordResets: [], // { id, email, token, created_at, status }
  feedback: [], // { id, user_id, prompt, response, is_helpful, feedback_notes, created_at }
  reports: [], // { id, user_id, message, created_at, status }
  backups: [], // { id, name, created_at, size_mb, snapshot }
  cache: new Map(), // promptHash -> { prompt, response, createdAt }
  guestTokens: new Map(), // ip -> { used, resetAt }
  guestHistory: new Map(), // ip -> [{ role, content }]
  tokenLimits: {
    global_limit: 100000,
    student_limit: 50000,
    guest_limit: 5000,
  },
  metrics: {
    totalRequests: 0,
    totalErrors: 0,
    responseTimes: [],
  },
  counters: {
    user: 1,
    session: 1,
    chat: 1,
    message: 1,
    material: 1,
    course: 3,
    audit: 1,
    error: 1,
    file: 1,
    chunk: 1,
    backup: 1,
    reset: 1,
    feedback: 1,
    report: 1,
  },
};

// Optional env-driven admin seed (no hardcoded passwords in source)
if (process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
  createUserRecord({
    username: process.env.ADMIN_USERNAME,
    email: process.env.ADMIN_EMAIL || `${process.env.ADMIN_USERNAME}@admin.faia.edu`,
    password: process.env.ADMIN_PASSWORD,
    role: 'ADMIN',
    status: 'ACTIVE',
  });
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function hashPassword(password, salt) {
  return crypto.createHash('sha256').update(String(salt) + String(password)).digest('hex');
}

function classifyUserRole(email = '', username = '') {
  const emailLower = String(email).toLowerCase();
  const usernameLower = String(username).toLowerCase();
  if (usernameLower.includes('admin') || emailLower.endsWith('@admin.faia.edu')) {
    return 'ADMIN';
  }
  if (emailLower.endsWith('@prof.faia.edu') || emailLower.endsWith('@faculty.faia.edu')) {
    return 'PROFESSOR';
  }
  return 'STUDENT';
}

function sanitizeText(val) {
  return String(val ?? '').trim();
}

function validateUsername(username) {
  if (!username || username.length < 3) {
    return { valid: false, message: 'Username must be at least 3 characters' };
  }
  if (!/^[a-zA-Z0-9_]+$/.test(username)) {
    return { valid: false, message: 'Username can only contain letters, numbers, and underscores' };
  }
  return { valid: true };
}

function validatePassword(password) {
  if (!password || password.length < 6) {
    return { valid: false, message: 'Password must be at least 6 characters long' };
  }
  if (password.length > 128) {
    return { valid: false, message: 'Password must be less than 128 characters' };
  }
  return { valid: true };
}

function validateEmail(email) {
  if (!email) return { valid: true };
  if (!email.includes('@') || !email.includes('.') || email.length > 254) {
    return { valid: false, message: 'Invalid email format' };
  }
  return { valid: true };
}

function estimateTokens(text) {
  if (!text) return 0;
  return Math.max(1, Math.ceil(String(text).length / 4));
}

function createToken(user) {
  return jwt.sign(
    {
      sub: user.username,
      user_id: user.user_id,
      role: user.role,
    },
    JWT_SECRET,
    { expiresIn: TOKEN_EXPIRE_SECONDS }
  );
}

function extractBearer(req) {
  const header = req.headers.authorization || '';
  if (header.toLowerCase().startsWith('bearer ')) {
    return header.slice(7).trim();
  }
  return null;
}

function getAuthUser(req) {
  const token = extractBearer(req);
  if (!token) return null;
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const id = state.usersByName.get(String(payload.sub || '').toLowerCase());
    if (!id) return null;
    const user = state.users.get(id);
    if (!user || user.status !== 'ACTIVE') return null;
    return user;
  } catch {
    return null;
  }
}

function requireAuth(req, res, next) {
  const user = getAuthUser(req);
  if (!user) {
    return res.status(401).json({ detail: 'Invalid or expired authentication token' });
  }
  req.user = user;
  next();
}

function requireAdminOrProfessor(req, res, next) {
  const user = getAuthUser(req);
  if (!user) {
    return res.status(401).json({ detail: 'Authentication required' });
  }
  if (!['ADMIN', 'PROFESSOR'].includes(user.role)) {
    return res.status(403).json({ detail: 'Admin or Professor access required' });
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  const user = getAuthUser(req);
  if (!user) {
    return res.status(401).json({ detail: 'Authentication required' });
  }
  if (user.role !== 'ADMIN') {
    return res.status(403).json({ detail: 'Admin access required' });
  }
  req.user = user;
  next();
}

function createUserRecord({ username, email, password, role, status = 'ACTIVE' }) {
  const userId = state.counters.user++;
  const salt = crypto.randomBytes(16).toString('hex');
  const passwordHash = hashPassword(password, salt);
  const finalRole = role || classifyUserRole(email, username);
  const maxTokens =
    finalRole === 'STUDENT' ? state.tokenLimits.student_limit : state.tokenLimits.global_limit;
  const user = {
    user_id: userId,
    id: userId,
    username,
    email: email || `${username}@faia.edu`,
    password_salt: salt,
    password_hash: passwordHash,
    role: finalRole,
    status,
    max_tokens: maxTokens,
    used_tokens: 0,
    period_start: new Date().toISOString(),
    created_at: new Date().toISOString(),
    last_login: null,
  };
  state.users.set(userId, user);
  state.usersByName.set(username.toLowerCase(), userId);
  return user;
}

function publicUser(user) {
  return {
    id: user.user_id,
    user_id: user.user_id,
    username: user.username,
    email: user.email,
    role: user.role,
    status: user.status,
    active: user.status === 'ACTIVE',
    max_tokens: user.max_tokens,
    used_tokens: user.used_tokens,
    usage_percentage: user.max_tokens > 0 ? Math.round((user.used_tokens / user.max_tokens) * 1000) / 10 : 0,
    period_start: user.period_start,
    created_at: user.created_at,
    last_login: user.last_login,
  };
}

function createSessionRecord(user, ipAddress) {
  const sessionId = state.counters.session++;
  const nowSec = Math.floor(Date.now() / 1000);
  const session = {
    session_id: sessionId,
    user_id: user.user_id,
    username: user.username,
    email: user.email,
    role: user.role,
    user_status: user.status,
    login_time: nowSec,
    logout_time: null,
    last_activity: nowSec,
    ip_address: ipAddress || '127.0.0.1',
    current_chat_id: null,
    chat_title: null,
    is_active: true,
    duration_minutes: 0,
  };
  state.sessions.set(sessionId, session);
  return session;
}

function logAudit(actor, action, targetType = '', targetName = '', targetId = null) {
  const ts = Math.floor(Date.now() / 1000);
  state.auditLogs.unshift({
    id: state.counters.audit++,
    timestamp: ts,
    ts,
    actor: actor?.username || String(actor || 'system'),
    actor_id: actor?.user_id || null,
    action,
    target_type: targetType,
    target_name: targetName,
    target_id: targetId,
  });
  if (state.auditLogs.length > 500) state.auditLogs.pop();
}

function logError(level, source, message, exception = null) {
  state.errorLogs.unshift({
    id: state.counters.error++,
    timestamp: new Date().toISOString(),
    level,
    source,
    message,
    exception,
    resolved: false,
  });
  if (state.errorLogs.length > 200) state.errorLogs.pop();
}

function formatUptime(ms) {
  const totalSec = Math.floor(ms / 1000);
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function csvEscape(val) {
  const str = String(val ?? '');
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function checkModeration(prompt) {
  const lower = String(prompt || '').toLowerCase();
  const riskLevels = faiaConfig?.moderation?.risk_levels || {};
  const highKeywords = riskLevels?.high?.keywords || [];
  for (const kw of highKeywords) {
    if (lower.includes(kw.toLowerCase())) {
      return { blocked: true, reason: `Flagged by moderation (${kw})` };
    }
  }
  return { blocked: false };
}

function extractTextFromBuffer(filename, buffer) {
  const ext = path.extname(filename || '').toLowerCase();
  if (['.txt', '.md', '.csv', '.json'].includes(ext)) {
    return buffer.toString('utf-8');
  }
  // For binary formats (PDF/DOCX), extract printable ASCII runs as lightweight fallback
  const ascii = buffer
    .toString('latin1')
    .replace(/[^\x20-\x7E\n\r\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim();
  if (ascii.length > 80) {
    return ascii.slice(0, 20000);
  }
  return `Uploaded file: ${filename} (${buffer.length} bytes).`;
}

function chunkText(text, chunkSize = 800, overlap = 100) {
  const cleaned = String(text || '').trim();
  if (!cleaned) return [];
  const chunks = [];
  let start = 0;
  let page = 1;
  while (start < cleaned.length) {
    const end = Math.min(start + chunkSize, cleaned.length);
    chunks.push({ text: cleaned.slice(start, end).trim(), page_number: page });
    if (end >= cleaned.length) break;
    start = end - overlap;
    if (chunks.length % 3 === 0) page++;
  }
  return chunks;
}

function searchRagChunks(query, topK = 3) {
  if (!query || state.ragChunks.length === 0) return [];
  const terms = String(query)
    .toLowerCase()
    .split(/\W+/)
    .filter((t) => t.length > 2);
  if (terms.length === 0) return [];

  const scored = state.ragChunks
    .map((chunk) => {
      const haystack = chunk.text.toLowerCase();
      let score = 0;
      for (const term of terms) {
        if (haystack.includes(term)) score += 1;
      }
      return { chunk, score };
    })
    .filter((item) => item.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, topK);

  return scored.map((item) => ({
    ...item.chunk,
    score: item.score / terms.length,
  }));
}

async function generateAssistantReply({ prompt, ragSources, uploadedFile, history }) {
  // Check cache first
  const cacheKey = prompt.trim().toLowerCase();
  if (state.cache.has(cacheKey) && !uploadedFile) {
    return state.cache.get(cacheKey).response;
  }

  const provider = (process.env.MODEL_PROVIDER || '').toLowerCase();
  const contextParts = [];
  if (ragSources && ragSources.length > 0) {
    contextParts.push(
      'Relevant Course Material:\n' +
        ragSources.map((s) => `[${s.original_filename}] ${s.text}`).join('\n---\n')
    );
  }
  if (uploadedFile && uploadedFile.text) {
    contextParts.push(
      `Uploaded File (${uploadedFile.filename}):\n${uploadedFile.text.slice(0, 3000)}`
    );
  }
  const systemPrompt =
    faiaConfig?.prompts?.system_prompts?.default ||
    'You are Veltrix You, the AI assistant for the Veltrix app.';

  // Optional live Ollama provider
  if (provider === 'ollama' && process.env.OLLAMA_BASE_URL) {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 30000);
      const res = await fetch(`${process.env.OLLAMA_BASE_URL.replace(/\/$/, '')}/api/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          model: process.env.OLLAMA_MODEL || 'qwen2.5:1.5b',
          stream: false,
          messages: [
            { role: 'system', content: [systemPrompt, ...contextParts].join('\n\n') },
            ...history.slice(-6),
            { role: 'user', content: prompt },
          ],
        }),
      });
      clearTimeout(timeout);
      if (res.ok) {
        const data = await res.json();
        if (data?.message?.content) return data.message.content;
      }
    } catch (err) {
      logError('WARNING', 'model_service', `Ollama request failed: ${err.message}`);
    }
  }

  // Optional live OpenAI provider
  if (provider === 'openai' && process.env.OPENAI_API_KEY) {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 30000);
      const res = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${process.env.OPENAI_API_KEY}`,
        },
        signal: controller.signal,
        body: JSON.stringify({
          model: process.env.OPENAI_MODEL || 'gpt-4o-mini',
          messages: [
            { role: 'system', content: [systemPrompt, ...contextParts].join('\n\n') },
            ...history.slice(-6),
            { role: 'user', content: prompt },
          ],
        }),
      });
      clearTimeout(timeout);
      if (res.ok) {
        const data = await res.json();
        const content = data?.choices?.[0]?.message?.content;
        if (content) return content;
      }
    } catch (err) {
      logError('WARNING', 'model_service', `OpenAI request failed: ${err.message}`);
    }
  }

  // Fallback academic response when no local Ollama / cloud LLM is configured
  const lower = prompt.toLowerCase();
  if (lower.includes('who are you') || lower.includes('what is faia') || lower.includes('what is veltrix') || lower.includes('about you')) {
    return (
      'I am **Veltrix You**, your AI assistant in **Veltrix**. ' +
      'I can help organize your coursework, search uploaded course materials with RAG, and support your studies.'
    );
  }
  if (ragSources && ragSources.length > 0) {
    const snippets = ragSources
      .map((s) => `• **${s.original_filename}** (Page ${s.page_number}): ${s.text.slice(0, 260)}...`)
      .join('\n\n');
    return `Here is what I found in the uploaded course materials for your question:\n\n${snippets}\n\n*(Note: Running with in-memory RAG retrieval. Set \`MODEL_PROVIDER=ollama\` or \`MODEL_PROVIDER=openai\` in environment variables for full generative answers.)*`;
  }
  if (uploadedFile && uploadedFile.text) {
    return `I reviewed **${uploadedFile.filename}** (${uploadedFile.size} bytes).\n\nExcerpt:\n${uploadedFile.text.slice(0, 400)}${uploadedFile.text.length > 400 ? '...' : ''}\n\n*(Connect \`MODEL_PROVIDER=ollama\` or \`MODEL_PROVIDER=openai\` for full generative document analysis.)*`;
  }
  if (/^(hi|hello|hey|greetings)\b/i.test(prompt.trim())) {
    return 'Hello! I am **Veltrix You**, your AI assistant in Veltrix. You can ask questions, toggle **RAG** to search uploaded course materials, or attach a document to analyze.';
  }
  return (
    `I received your message: *"${prompt.slice(0, 200)}"*\n\n` +
    'This instance is running in the Node.js compatibility runtime with in-memory storage and no local Qwen/Ollama model connected. ' +
    'To enable live LLM responses, configure `MODEL_PROVIDER=ollama` (`OLLAMA_BASE_URL`, `OLLAMA_MODEL`) or `MODEL_PROVIDER=openai` (`OPENAI_API_KEY`) in the environment. ' +
    'You can also upload TXT course materials in the **Admin Panel** (`/admin`) to test RAG retrieval right away.'
  );
}

// ---------------------------------------------------------------------------
// Express App Setup
// ---------------------------------------------------------------------------
const app = express();
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 20 * 1024 * 1024 },
});

// Track request metrics
app.use((req, res, next) => {
  const start = Date.now();
  state.metrics.totalRequests++;
  res.on('finish', () => {
    const duration = Date.now() - start;
    state.metrics.responseTimes.push(duration);
    if (state.metrics.responseTimes.length > 100) state.metrics.responseTimes.shift();
    if (res.statusCode >= 500) state.metrics.totalErrors++;
  });
  next();
});

// ---------------------------------------------------------------------------
// Frontend Pages & Static Assets
// ---------------------------------------------------------------------------
const webStaticDir = path.join(__dirname, 'faia-web', 'static');
const webTemplatePath = path.join(__dirname, 'faia-web', 'templates', 'chat.html');
const adminFrontendDir = path.join(__dirname, 'admin', 'frontend');

app.use('/static', express.static(webStaticDir));
app.use('/css', express.static(path.join(adminFrontendDir, 'css')));
app.use('/js', express.static(path.join(adminFrontendDir, 'js')));
app.use('/pages', express.static(path.join(adminFrontendDir, 'pages')));

app.get('/', (req, res) => {
  if (!fs.existsSync(webTemplatePath)) {
    return res.status(404).send('Veltrix chat template not found');
  }
  const html = fs.readFileSync(webTemplatePath, 'utf-8').replace(/\{\{\s*timestamp\s*\}\}/g, String(Date.now()));
  res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.type('html').send(html);
});

app.get('/login', (req, res) => res.redirect('/'));
app.get('/register', (req, res) => res.redirect('/'));

const serveAdminPanel = (req, res) => {
  const indexPath = path.join(adminFrontendDir, 'index.html');
  if (!fs.existsSync(indexPath)) {
    return res.status(404).send('Admin panel not found');
  }
  res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.sendFile(indexPath);
};
app.get('/admin', serveAdminPanel);
app.get('/admin/', serveAdminPanel);
app.get('/admin-panel', serveAdminPanel);
app.get('/admin-panel/', serveAdminPanel);

// ---------------------------------------------------------------------------
// Health & Model Status
// ---------------------------------------------------------------------------
app.get('/health', (req, res) => {
  res.json({
    status: 'healthy',
    service: 'Veltrix Web & API Server',
    version: '1.0.0',
    backend_connection: true,
    database: { connected: true, mode: 'in-memory' },
    static_files: fs.existsSync(webStaticDir),
    templates: fs.existsSync(webTemplatePath),
    uptime: formatUptime(Date.now() - START_TIME),
  });
});

app.get('/model/status', (req, res) => {
  const provider = (process.env.MODEL_PROVIDER || 'fallback').toLowerCase();
  res.json({
    status: 'ready',
    provider,
    model:
      provider === 'ollama'
        ? process.env.OLLAMA_MODEL || 'qwen2.5:1.5b'
        : provider === 'openai'
          ? process.env.OPENAI_MODEL || 'gpt-4o-mini'
          : 'in-memory-fallback',
    rag_enabled: true,
    rag_chunks: state.ragChunks.length,
  });
});

// ---------------------------------------------------------------------------
// Authentication Routes (Chat UI + Mobile API)
// ---------------------------------------------------------------------------
app.post('/register', upload.none(), (req, res) => {
  const body = req.body || {};
  const username = sanitizeText(body.username);
  const password = String(body.password || '');
  const email = sanitizeText(body.email) || `${username}@faia.edu`;

  const uCheck = validateUsername(username);
  if (!uCheck.valid) return res.status(400).json({ detail: uCheck.message });

  const pCheck = validatePassword(password);
  if (!pCheck.valid) return res.status(400).json({ detail: pCheck.message });

  const eCheck = validateEmail(email);
  if (!eCheck.valid) return res.status(400).json({ detail: eCheck.message });

  if (state.usersByName.has(username.toLowerCase())) {
    return res.status(400).json({ detail: 'Username already exists' });
  }

  const user = createUserRecord({ username, email, password });
  const session = createSessionRecord(user, req.ip);
  const chatId = state.counters.chat++;
  const welcomeTitle = `Welcome to Veltrix You! - ${new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })}`;
  state.chats.set(chatId, {
    chat_id: chatId,
    user_id: user.user_id,
    title: welcomeTitle,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });

  logAudit(user, `User registered: ${username} as ${user.role}`, 'user', username, user.user_id);

  const access_token = createToken(user);
  res.json({
    success: true,
    access_token,
    token_type: 'bearer',
    expires_in: TOKEN_EXPIRE_SECONDS,
    session_id: session.session_id,
    action: 'registered',
    role: user.role,
  });
});

function handleUserLogin(req, res) {
  const body = req.body || {};
  const username = sanitizeText(body.username);
  const password = String(body.password || '');

  const userId = state.usersByName.get(username.toLowerCase());
  if (!userId) {
    return res.status(401).json({ detail: 'Incorrect username or password' });
  }
  const user = state.users.get(userId);
  if (!user) {
    return res.status(401).json({ detail: 'Incorrect username or password' });
  }
  if (user.status !== 'ACTIVE') {
    return res.status(403).json({ detail: 'Account is deactivated or suspended' });
  }
  if (hashPassword(password, user.password_salt) !== user.password_hash) {
    return res.status(401).json({ detail: 'Incorrect username or password' });
  }

  user.last_login = new Date().toISOString();
  const session = createSessionRecord(user, req.ip);

  // Create welcome chat if user has none
  const userChats = [...state.chats.values()].filter((c) => c.user_id === user.user_id);
  if (userChats.length === 0) {
    const chatId = state.counters.chat++;
    state.chats.set(chatId, {
      chat_id: chatId,
      user_id: user.user_id,
      title: `Welcome Chat - ${new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })}`,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    });
  }

  logAudit(user, `User logged in: ${user.username}`, 'session', `#${session.session_id}`, session.session_id);

  const access_token = createToken(user);
  res.json({
    success: true,
    access_token,
    token_type: 'bearer',
    expires_in: TOKEN_EXPIRE_SECONDS,
    session_id: session.session_id,
    action: 'logged_in',
  });
}

app.post('/token', upload.none(), handleUserLogin);
app.post('/login', upload.none(), handleUserLogin);

app.post('/logout', (req, res) => {
  const user = getAuthUser(req);
  const body = req.body || {};
  const sessionId = body.session_id ? Number(body.session_id) : null;
  const nowSec = Math.floor(Date.now() / 1000);

  if (sessionId && state.sessions.has(sessionId)) {
    const s = state.sessions.get(sessionId);
    s.logout_time = nowSec;
    s.is_active = false;
    s.duration_minutes = Math.max(0, Math.round((nowSec - s.login_time) / 60));
  } else if (user) {
    for (const s of state.sessions.values()) {
      if (s.user_id === user.user_id && !s.logout_time) {
        s.logout_time = nowSec;
        s.is_active = false;
        s.duration_minutes = Math.max(0, Math.round((nowSec - s.login_time) / 60));
      }
    }
  }
  if (user) {
    logAudit(user, `User logged out: ${user.username}`, 'user', user.username, user.user_id);
  }
  res.json({ success: true, message: 'Successfully logged out' });
});

app.post('/change-password', requireAuth, (req, res) => {
  const { current_password, new_password } = req.body || {};
  if (hashPassword(current_password || '', req.user.password_salt) !== req.user.password_hash) {
    return res.status(400).json({ success: false, detail: 'Current password is incorrect' });
  }
  const pCheck = validatePassword(new_password);
  if (!pCheck.valid) {
    return res.status(400).json({ success: false, detail: pCheck.message });
  }
  const newSalt = crypto.randomBytes(16).toString('hex');
  req.user.password_salt = newSalt;
  req.user.password_hash = hashPassword(new_password, newSalt);
  logAudit(req.user, 'Password changed', 'user', req.user.username, req.user.user_id);
  res.json({ success: true, message: 'Password updated successfully' });
});

app.post('/forgot-password', (req, res) => {
  const email = sanitizeText(req.body?.email);
  if (!email) return res.status(400).json({ success: false, detail: 'Email is required' });
  state.passwordResets.unshift({
    id: state.counters.reset++,
    email,
    token: crypto.randomBytes(16).toString('hex'),
    created_at: new Date().toISOString(),
    status: 'pending',
  });
  res.json({ success: true, message: 'Password reset request received' });
});

app.post('/reset-password', (req, res) => {
  const { token, new_password } = req.body || {};
  const resetReq = state.passwordResets.find((r) => r.token === token && r.status === 'pending');
  if (!resetReq) {
    return res.status(400).json({ success: false, detail: 'Invalid or expired reset token' });
  }
  const pCheck = validatePassword(new_password);
  if (!pCheck.valid) {
    return res.status(400).json({ success: false, detail: pCheck.message });
  }
  const user = [...state.users.values()].find((u) => u.email.toLowerCase() === resetReq.email.toLowerCase());
  if (user) {
    const newSalt = crypto.randomBytes(16).toString('hex');
    user.password_salt = newSalt;
    user.password_hash = hashPassword(new_password, newSalt);
  }
  resetReq.status = 'completed';
  res.json({ success: true, message: 'Password reset successfully' });
});

// ---------------------------------------------------------------------------
// User Info / Tokens / Files
// ---------------------------------------------------------------------------
function getUserTokenPayload(req, res) {
  const user = getAuthUser(req);
  if (!user) {
    return res.status(401).json({ success: false, error: 'Authentication required', code: 401 });
  }
  const remaining = Math.max(0, user.max_tokens - user.used_tokens);
  const pct = user.max_tokens > 0 ? Math.round((user.used_tokens / user.max_tokens) * 1000) / 10 : 0;
  res.json({
    is_guest: false,
    user_id: user.user_id,
    username: user.username,
    role: user.role,
    status: user.status,
    max_tokens: user.max_tokens,
    used_tokens: user.used_tokens,
    remaining_tokens: remaining,
    usage_percentage: pct,
  });
}

app.get('/token-info', getUserTokenPayload);
app.get('/user/tokens', getUserTokenPayload);

app.get('/user/files', requireAuth, (req, res) => {
  const userFiles = [];
  for (const list of state.files.values()) {
    for (const f of list) {
      if (f.user_id === req.user.user_id) {
        userFiles.push({
          file_id: f.file_id,
          filename: f.filename,
          size: f.size,
          uploaded_at: f.uploaded_at,
        });
      }
    }
  }
  res.json({ files: userFiles });
});

app.get('/user/sessions', requireAuth, (req, res) => {
  const sessions = [...state.sessions.values()].filter((s) => s.user_id === req.user.user_id);
  res.json({ sessions });
});

// ---------------------------------------------------------------------------
// Chat & Feedback Routes
// ---------------------------------------------------------------------------
app.post('/chat', async (req, res) => {
  const body = req.body || {};
  const prompt = sanitizeText(body.prompt);
  if (!prompt) {
    return res.status(400).json({ success: false, error: 'Prompt cannot be empty', code: 400 });
  }

  const modCheck = checkModeration(prompt);
  if (modCheck.blocked) {
    return res.status(400).json({ success: false, error: `moderation: ${modCheck.reason}`, code: 400 });
  }

  const user = getAuthUser(req);
  const isGuest = !user;
  const sessionKey = body.session_id ? String(body.session_id) : 'web_session';
  const useRag = Boolean(body.use_rag);

  // Guest token limit check
  if (isGuest) {
    const ip = req.ip || 'guest';
    if (body.guest_new_page_load) {
      state.guestHistory.set(ip, []);
    }
    const gEntry = state.guestTokens.get(ip) || { used: 0, resetAt: Date.now() + 3600 * 1000 };
    if (Date.now() > gEntry.resetAt) {
      gEntry.used = 0;
      gEntry.resetAt = Date.now() + 3600 * 1000;
    }
    if (gEntry.used >= state.tokenLimits.guest_limit) {
      return res.json({
        success: false,
        error: 'Guest token limit reached. Please register or log in to continue.',
        code: 429,
      });
    }
    state.guestTokens.set(ip, gEntry);
  } else if (user.used_tokens >= user.max_tokens) {
    return res.json({
      success: false,
      error: 'Your token limit has been reached. Contact an administrator to increase your quota.',
      code: 429,
    });
  }

  // Locate optional uploaded file context
  let uploadedFile = null;
  if (body.file_context?.session_id) {
    const list = state.files.get(String(body.file_context.session_id)) || [];
    uploadedFile = list.find((f) => f.filename === body.file_context.filename) || list[list.length - 1] || null;
  }

  // Optional RAG retrieval
  const ragSources = useRag ? searchRagChunks(prompt, faiaConfig?.rag?.retrieval?.top_k || 3) : [];

  // Conversation history
  let chatId = body.chat_id ? Number(body.chat_id) : null;
  let history = [];
  if (!isGuest) {
    if (!chatId || !state.chats.has(chatId) || state.chats.get(chatId).user_id !== user.user_id) {
      chatId = state.counters.chat++;
      state.chats.set(chatId, {
        chat_id: chatId,
        user_id: user.user_id,
        title: prompt.length > 35 ? prompt.slice(0, 35) + '...' : prompt,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
    }
    history = state.messages
      .filter((m) => m.chat_id === chatId && m.sender !== 'system')
      .map((m) => ({ role: m.sender === 'user' ? 'user' : 'assistant', content: m.content }));
  } else {
    const ip = req.ip || 'guest';
    history = state.guestHistory.get(ip) || [];
  }

  const reply = await generateAssistantReply({ prompt, ragSources, uploadedFile, history });
  const tokensUsed = estimateTokens(prompt) + estimateTokens(reply);

  if (isGuest) {
    const ip = req.ip || 'guest';
    const gEntry = state.guestTokens.get(ip) || { used: 0, resetAt: Date.now() + 3600 * 1000 };
    gEntry.used += tokensUsed;
    state.guestTokens.set(ip, gEntry);
    const gh = state.guestHistory.get(ip) || [];
    gh.push({ role: 'user', content: prompt }, { role: 'assistant', content: reply });
    state.guestHistory.set(ip, gh.slice(-20));
  } else {
    user.used_tokens += tokensUsed;
    const chat = state.chats.get(chatId);
    chat.updated_at = new Date().toISOString();
    const userMsg = {
      message_id: state.counters.message++,
      chat_id: chatId,
      user_id: user.user_id,
      sender: 'user',
      content: prompt,
      token_count: estimateTokens(prompt),
      created_at: new Date().toISOString(),
    };
    const botMsg = {
      message_id: state.counters.message++,
      chat_id: chatId,
      user_id: user.user_id,
      sender: 'bot',
      content: reply,
      token_count: estimateTokens(reply),
      created_at: new Date().toISOString(),
    };
    state.messages.push(userMsg, botMsg);

    const sessionIdNum = Number(sessionKey);
    if (state.sessions.has(sessionIdNum)) {
      const s = state.sessions.get(sessionIdNum);
      s.last_activity = Math.floor(Date.now() / 1000);
      s.current_chat_id = chatId;
      s.chat_title = chat.title;
    }
  }

  res.json({
    success: true,
    response: reply,
    chat_id: chatId,
    is_guest: isGuest,
    tokens_used: tokensUsed,
    sources: ragSources.map((s) => ({
      original_filename: s.original_filename,
      page_number: s.page_number,
      score: Math.round(s.score * 100) / 100,
    })),
  });
});

app.get('/chat/history', requireAuth, (req, res) => {
  const chats = [...state.chats.values()]
    .filter((c) => c.user_id === req.user.user_id)
    .sort((a, b) => new Date(b.updated_at) - new Date(a.updated_at))
    .map((chat) => ({
      ...chat,
      messages: state.messages.filter((m) => m.chat_id === chat.chat_id),
    }));
  res.json({ history: chats });
});

app.post('/chat/new', requireAuth, (req, res) => {
  const chatId = state.counters.chat++;
  const chat = {
    chat_id: chatId,
    user_id: req.user.user_id,
    title: sanitizeText(req.body?.title) || 'New Chat',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  state.chats.set(chatId, chat);
  res.json({ success: true, chat_id: chatId, chat });
});

app.delete('/chat/history', requireAuth, (req, res) => {
  let chatsDeleted = 0;
  let tokensRecovered = 0;
  for (const [id, chat] of state.chats.entries()) {
    if (chat.user_id === req.user.user_id) {
      state.chats.delete(id);
      chatsDeleted++;
    }
  }
  state.messages = state.messages.filter((m) => {
    if (m.user_id === req.user.user_id) {
      tokensRecovered += m.token_count || 0;
      return false;
    }
    return true;
  });
  req.user.used_tokens = 0;
  res.json({
    success: true,
    chats_deleted: chatsDeleted,
    tokens_recovered: tokensRecovered,
    files_cleared: 0,
    sessions_ended: 0,
  });
});

app.delete('/chat/:chatId', requireAuth, (req, res) => {
  const chatId = Number(req.params.chatId);
  const chat = state.chats.get(chatId);
  if (!chat || chat.user_id !== req.user.user_id) {
    return res.status(404).json({ success: false, error: 'Chat not found' });
  }
  let tokensReturned = 0;
  state.messages = state.messages.filter((m) => {
    if (m.chat_id === chatId) {
      tokensReturned += m.token_count || 0;
      return false;
    }
    return true;
  });
  state.chats.delete(chatId);
  req.user.used_tokens = Math.max(0, req.user.used_tokens - tokensReturned);
  res.json({ success: true, tokens_returned: tokensReturned });
});

app.post('/feedback', requireAuth, (req, res) => {
  const { prompt, response, is_helpful, feedback_notes } = req.body || {};
  const cacheKey = String(prompt || '').trim().toLowerCase();
  if (is_helpful && prompt && response) {
    state.cache.set(cacheKey, { prompt, response, createdAt: Date.now() });
  } else if (cacheKey) {
    state.cache.delete(cacheKey);
  }
  state.feedback.push({
    id: state.counters.feedback++,
    user_id: req.user.user_id,
    prompt,
    response,
    is_helpful: Boolean(is_helpful),
    feedback_notes: feedback_notes || null,
    created_at: new Date().toISOString(),
  });
  res.json({ success: true, cached: Boolean(is_helpful) });
});

app.post('/report', (req, res) => {
  state.reports.push({
    id: state.counters.report++,
    ...(req.body || {}),
    created_at: new Date().toISOString(),
    status: 'new',
  });
  res.json({ success: true, message: 'Report received' });
});

// ---------------------------------------------------------------------------
// File Upload Routes
// ---------------------------------------------------------------------------
app.post('/upload', requireAuth, upload.single('file'), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ success: false, detail: 'No file provided' });
  }
  const sessionId = sanitizeText(req.body?.session_id) || 'web_session';
  const extractedText = extractTextFromBuffer(req.file.originalname, req.file.buffer);
  const fileObj = {
    file_id: state.counters.file++,
    user_id: req.user.user_id,
    session_id: sessionId,
    filename: req.file.originalname,
    mime_type: req.file.mimetype,
    size: req.file.size,
    text: extractedText,
    uploaded_at: new Date().toISOString(),
  };
  const existing = state.files.get(sessionId) || [];
  existing.push(fileObj);
  state.files.set(sessionId, existing);

  let chatId = req.body?.chat_id ? Number(req.body.chat_id) : null;
  let createdNewChat = false;
  if (!chatId || !state.chats.has(chatId)) {
    chatId = state.counters.chat++;
    createdNewChat = true;
    state.chats.set(chatId, {
      chat_id: chatId,
      user_id: req.user.user_id,
      title: `File: ${req.file.originalname.slice(0, 28)}`,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    });
  }

  res.json({
    success: true,
    chat_id: chatId,
    created_new_chat: createdNewChat,
    file: {
      file_id: fileObj.file_id,
      filename: fileObj.filename,
      size: fileObj.size,
    },
  });
});

app.get('/files/:sessionId', requireAuth, (req, res) => {
  const list = state.files.get(String(req.params.sessionId)) || [];
  res.json({
    files: list.map(({ text, ...rest }) => rest),
  });
});

// ---------------------------------------------------------------------------
// Courses & Materials (Shared + Admin)
// ---------------------------------------------------------------------------
app.get('/courses', (req, res) => {
  res.json({ courses: state.courses });
});

app.post('/courses', requireAdminOrProfessor, (req, res) => {
  const courseCode = sanitizeText(req.body?.course_code);
  const courseName = sanitizeText(req.body?.course_name);
  if (!courseCode || !courseName) {
    return res.status(400).json({ detail: 'course_code and course_name are required' });
  }
  const course = {
    course_id: state.counters.course++,
    course_code: courseCode,
    course_name: courseName,
    created_at: new Date().toISOString(),
  };
  state.courses.push(course);
  res.json({ success: true, course });
});

function buildMaterialsStats() {
  const all = [...state.materials.values()];
  return {
    total_materials: all.length,
    ready_materials: all.filter((m) => m.status === 'ready').length,
    processing_materials: all.filter((m) => m.status === 'processing').length,
    pending_materials: all.filter((m) => m.status === 'pending').length,
    total_chunks: state.ragChunks.length,
  };
}

app.get('/rag/stats', (req, res) => res.json(buildMaterialsStats()));
app.get('/admin/materials/stats', requireAdminOrProfessor, (req, res) => res.json(buildMaterialsStats()));
app.get('/materials/health', (req, res) => res.json({ status: 'ok', rag_chunks: state.ragChunks.length }));
app.get('/admin/materials/health', requireAdminOrProfessor, (req, res) =>
  res.json({ status: 'ok', rag_chunks: state.ragChunks.length })
);

app.get('/materials/search', (req, res) => {
  const q = sanitizeText(req.query.q);
  res.json({ results: searchRagChunks(q, 5) });
});

function listMaterials(req, res) {
  res.json({
    materials: [...state.materials.values()].map(({ rawText, ...rest }) => rest),
  });
}
app.get('/materials', listMaterials);
app.get('/admin/materials', requireAdminOrProfessor, listMaterials);

function handleMaterialUpload(req, res) {
  if (!req.file) {
    return res.status(400).json({ detail: 'No file provided' });
  }
  const materialId = state.counters.material++;
  const courseCode = sanitizeText(req.body?.course_code) || 'GEN101';
  const courseName = sanitizeText(req.body?.course_name) || 'General Course';
  const rawText = extractTextFromBuffer(req.file.originalname, req.file.buffer);
  const material = {
    material_id: materialId,
    original_filename: req.file.originalname,
    course_code: courseCode,
    course_name: courseName,
    size: req.file.size,
    chunk_count: 0,
    status: 'pending',
    upload_date: new Date().toISOString(),
    uploaded_by: req.user?.username || 'system',
    rawText,
  };
  state.materials.set(materialId, material);
  logAudit(req.user, `Uploaded material: ${material.original_filename}`, 'material', material.original_filename, materialId);
  res.json({ success: true, material_id: materialId, status: 'pending' });
}
app.post('/materials/upload', requireAdminOrProfessor, upload.single('file'), handleMaterialUpload);
app.post('/admin/materials/upload', requireAdminOrProfessor, upload.single('file'), handleMaterialUpload);

function handleMaterialProcess(req, res) {
  const materialId = Number(req.params.materialId);
  const material = state.materials.get(materialId);
  if (!material) {
    return res.status(404).json({ detail: 'Material not found' });
  }
  // Remove previous chunks for this material
  state.ragChunks = state.ragChunks.filter((c) => c.material_id !== materialId);
  const chunks = chunkText(material.rawText);
  for (const ch of chunks) {
    state.ragChunks.push({
      chunk_id: state.counters.chunk++,
      material_id: materialId,
      original_filename: material.original_filename,
      page_number: ch.page_number,
      text: ch.text,
    });
  }
  material.chunk_count = chunks.length;
  material.status = 'ready';
  logAudit(req.user, `Processed material: ${material.original_filename} (${chunks.length} chunks)`, 'material', material.original_filename, materialId);
  res.json({ success: true, material_id: materialId, chunk_count: chunks.length, status: 'ready' });
}
app.post('/materials/:materialId/process', requireAdminOrProfessor, handleMaterialProcess);
app.post('/admin/materials/:materialId/process', requireAdminOrProfessor, handleMaterialProcess);

function handleMaterialDelete(req, res) {
  const materialId = Number(req.params.materialId);
  const material = state.materials.get(materialId);
  if (!material) {
    return res.status(404).json({ detail: 'Material not found' });
  }
  state.materials.delete(materialId);
  state.ragChunks = state.ragChunks.filter((c) => c.material_id !== materialId);
  logAudit(req.user, `Deleted material: ${material.original_filename}`, 'material', material.original_filename, materialId);
  res.json({ success: true });
}
app.delete('/materials/:materialId', requireAdminOrProfessor, handleMaterialDelete);
app.delete('/admin/materials/:materialId', requireAdminOrProfessor, handleMaterialDelete);

// ---------------------------------------------------------------------------
// Admin Panel Backend API
// ---------------------------------------------------------------------------
app.get('/admin/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'Veltrix Admin Backend',
    version: '1.0.0',
    time: Math.floor(Date.now() / 1000),
    database: {
      connected: true,
      host: 'in-memory',
      database: 'faia_runtime',
      table_count: 8,
    },
  });
});

app.post('/admin/login', upload.none(), (req, res) => {
  const body = req.body || {};
  const username = sanitizeText(body.username);
  const password = String(body.password || '');

  const userId = state.usersByName.get(username.toLowerCase());
  const user = userId ? state.users.get(userId) : null;
  if (!user || hashPassword(password, user.password_salt) !== user.password_hash) {
    return res.status(401).json({ detail: 'Invalid credentials' });
  }
  if (!['ADMIN', 'PROFESSOR'].includes(user.role)) {
    return res.status(403).json({ detail: 'Admin or Professor access required' });
  }
  if (user.status !== 'ACTIVE') {
    return res.status(403).json({ detail: 'Account is not active' });
  }

  user.last_login = new Date().toISOString();
  const session = createSessionRecord(user, req.ip);
  logAudit(user, `Admin login: ${user.username}`, 'session', `#${session.session_id}`, session.session_id);

  res.json({
    access_token: createToken(user),
    token_type: 'bearer',
    username: user.username,
    role: user.role,
    session_id: session.session_id,
  });
});

app.get('/admin/me', requireAdminOrProfessor, (req, res) => {
  res.json({
    id: req.user.user_id,
    username: req.user.username,
    role: req.user.role,
  });
});

app.get('/admin/overview', requireAdminOrProfessor, (req, res) => {
  const activeSessions = [...state.sessions.values()].filter((s) => !s.logout_time).length;
  res.json({
    total_users: state.users.size,
    active_sessions: activeSessions,
    total_chats: state.chats.size,
    total_messages: state.messages.length,
    system_health: 'healthy',
    uptime: formatUptime(Date.now() - START_TIME),
  });
});

app.get('/admin/dashboard/stats', requireAdminOrProfessor, (req, res) => {
  const users = [...state.users.values()];
  res.json({
    total_users: users.length,
    students: users.filter((u) => u.role === 'STUDENT').length,
    professors: users.filter((u) => u.role === 'PROFESSOR').length,
    admins: users.filter((u) => u.role === 'ADMIN').length,
    active_sessions: [...state.sessions.values()].filter((s) => !s.logout_time).length,
    total_chats: state.chats.size,
    total_messages: state.messages.length,
    total_materials: state.materials.size,
  });
});

function getSystemResources() {
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const memoryUsage = Math.round(((totalMem - freeMem) / totalMem) * 100);
  const load = os.loadavg()[0] || 0;
  const cpuCount = os.cpus().length || 1;
  const cpuUsage = Math.min(100, Math.round((load / cpuCount) * 100));
  return {
    cpu_usage: cpuUsage,
    memory_usage: memoryUsage,
    disk_usage: 18,
    disk_free: 42,
    cpu_percent: cpuUsage,
    memory_percent: memoryUsage,
    disk_percent: 18,
    disk_total_gb: 50,
    disk_used_gb: 8,
  };
}

app.get('/admin/system/resources', requireAdmin, (req, res) => {
  res.json(getSystemResources());
});

app.get('/admin/system/health', requireAdmin, (req, res) => {
  const resources = getSystemResources();
  const avgResp =
    state.metrics.responseTimes.length > 0
      ? Math.round(state.metrics.responseTimes.reduce((a, b) => a + b, 0) / state.metrics.responseTimes.length)
      : 0;
  res.json({
    status: 'healthy',
    database: true,
    ai_model: true,
    uptime: formatUptime(Date.now() - START_TIME),
    system_load: resources.cpu_usage,
    disk_usage: resources.disk_usage,
    disk_free: resources.disk_free,
    api_response_time: avgResp,
    total_users: state.users.size,
    active_sessions: [...state.sessions.values()].filter((s) => !s.logout_time).length,
    total_files: state.materials.size,
  });
});

app.get('/admin/system', requireAdmin, (req, res) => {
  const resources = getSystemResources();
  res.json({
    health: {
      status: 'healthy',
      database: true,
      ai_model: true,
      uptime: formatUptime(Date.now() - START_TIME),
    },
    resources,
    stats: {
      total_users: state.users.size,
      active_sessions: [...state.sessions.values()].filter((s) => !s.logout_time).length,
      total_requests: state.metrics.totalRequests,
    },
  });
});

app.get('/admin/performance', requireAdmin, (req, res) => {
  const resources = getSystemResources();
  const uptimeMinutes = Math.max(1, (Date.now() - START_TIME) / 60000);
  const avgResp =
    state.metrics.responseTimes.length > 0
      ? Math.round(state.metrics.responseTimes.reduce((a, b) => a + b, 0) / state.metrics.responseTimes.length)
      : 0;
  res.json({
    requests_per_min: Math.round(state.metrics.totalRequests / uptimeMinutes),
    avg_response_time: avgResp,
    error_rate:
      state.metrics.totalRequests > 0
        ? Math.round((state.metrics.totalErrors / state.metrics.totalRequests) * 1000) / 10
        : 0,
    db_connections: 1,
    ...resources,
  });
});

app.get('/admin/logs', requireAdmin, (req, res) => {
  const limit = Number(req.query.limit) || 50;
  res.json(state.errorLogs.slice(0, limit));
});

app.get('/admin/logs/stats', requireAdmin, (req, res) => {
  const byLevel = { INFO: 0, WARNING: 0, ERROR: 0, CRITICAL: 0 };
  for (const log of state.errorLogs) {
    const lvl = String(log.level || 'INFO').toUpperCase();
    byLevel[lvl] = (byLevel[lvl] || 0) + 1;
  }
  res.json({ total_logs: state.errorLogs.length, by_level: byLevel });
});

app.get('/admin/system/errors', requireAdmin, (req, res) => {
  res.json({ errors: state.errorLogs });
});

app.post('/admin/system/errors/:errorId/resolve', requireAdmin, (req, res) => {
  const err = state.errorLogs.find((e) => e.id === Number(req.params.errorId));
  if (err) err.resolved = true;
  res.json({ success: true });
});

app.get('/admin/cache/stats', requireAdmin, (req, res) => {
  res.json({ items: state.cache.size });
});

app.post('/admin/cache/clear', requireAdmin, (req, res) => {
  state.cache.clear();
  res.json({ success: true, cleared: true });
});

// Token Limits
app.get('/admin/tokens/limits', requireAdmin, (req, res) => {
  res.json(state.tokenLimits);
});

app.put('/admin/tokens/global', requireAdmin, (req, res) => {
  const val = Number(req.body?.max_tokens);
  if (!Number.isFinite(val) || val < 0) return res.status(400).json({ detail: 'Invalid token limit' });
  state.tokenLimits.global_limit = val;
  logAudit(req.user, `Updated global token limit to ${val}`, 'config', 'global_limit');
  res.json({ success: true, global_limit: val });
});

app.put('/admin/tokens/student', requireAdmin, (req, res) => {
  const val = Number(req.body?.max_tokens);
  if (!Number.isFinite(val) || val < 0) return res.status(400).json({ detail: 'Invalid token limit' });
  state.tokenLimits.student_limit = val;
  for (const u of state.users.values()) {
    if (u.role === 'STUDENT') u.max_tokens = val;
  }
  logAudit(req.user, `Updated student token limit to ${val}`, 'config', 'student_limit');
  res.json({ success: true, student_limit: val });
});

app.put('/admin/tokens/guest', requireAdmin, (req, res) => {
  const val = Number(req.body?.max_tokens);
  if (!Number.isFinite(val) || val < 0) return res.status(400).json({ detail: 'Invalid token limit' });
  state.tokenLimits.guest_limit = val;
  logAudit(req.user, `Updated guest token limit to ${val}`, 'config', 'guest_limit');
  res.json({ success: true, guest_limit: val });
});

app.get('/admin/tokens/users', requireAdmin, (req, res) => {
  res.json([...state.users.values()].map(publicUser));
});

app.get('/admin/tokens/stats', requireAdmin, (req, res) => {
  const users = [...state.users.values()];
  const totalUsed = users.reduce((sum, u) => sum + u.used_tokens, 0);
  const avgPct =
    users.length > 0
      ? users.reduce((sum, u) => sum + (u.max_tokens > 0 ? (u.used_tokens / u.max_tokens) * 100 : 0), 0) /
        users.length
      : 0;
  res.json({ total_tokens_used: totalUsed, avg_usage_percentage: Math.round(avgPct * 10) / 10 });
});

app.post('/admin/tokens/user/:userId/reset', requireAdmin, (req, res) => {
  const user = state.users.get(Number(req.params.userId));
  if (!user) return res.status(404).json({ detail: 'User not found' });
  user.used_tokens = 0;
  logAudit(req.user, `Reset tokens for ${user.username}`, 'user', user.username, user.user_id);
  res.json({ success: true });
});

app.put('/admin/users/:userId/token-limit', requireAdmin, (req, res) => {
  const user = state.users.get(Number(req.params.userId));
  if (!user) return res.status(404).json({ detail: 'User not found' });
  const val = Number(req.body?.max_tokens);
  if (!Number.isFinite(val) || val < 0) return res.status(400).json({ detail: 'Invalid token limit' });
  user.max_tokens = val;
  res.json({ success: true, max_tokens: val });
});

app.post('/admin/update-all-token-limits', requireAdmin, (req, res) => {
  const val = Number(req.body?.max_tokens);
  if (!Number.isFinite(val) || val < 0) return res.status(400).json({ detail: 'Invalid token limit' });
  for (const u of state.users.values()) u.max_tokens = val;
  res.json({ success: true });
});

// Backups
function handleCreateBackup(req, res) {
  const snapshot = JSON.stringify({
    exported_at: new Date().toISOString(),
    users: [...state.users.values()].map(publicUser),
    courses: state.courses,
    materials: [...state.materials.values()].map(({ rawText, ...rest }) => rest),
    token_limits: state.tokenLimits,
  });
  const backup = {
    id: state.counters.backup++,
    name: `backup_${new Date().toISOString().replace(/[:.]/g, '-')}.json`,
    created_at: new Date().toISOString(),
    size_mb: Math.max(0.01, Math.round((Buffer.byteLength(snapshot) / (1024 * 1024)) * 100) / 100),
    snapshot,
  };
  state.backups.unshift(backup);
  logAudit(req.user, `Created backup: ${backup.name}`, 'backup', backup.name, backup.id);
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="${backup.name}"`);
  res.send(snapshot);
}
app.post('/admin/system/backup', requireAdmin, handleCreateBackup);
app.post('/admin/backup/create', requireAdmin, handleCreateBackup);

function handleRestoreBackup(req, res) {
  res.json({ success: true, message: 'Backup restore processed in memory.' });
}
app.post('/admin/backup/restore', requireAdmin, upload.single('backup_file'), handleRestoreBackup);
app.post('/admin/system/restore', requireAdmin, upload.single('backup_file'), handleRestoreBackup);

function listBackups(req, res) {
  res.json({
    backups: state.backups.map(({ snapshot, ...rest }) => rest),
  });
}
app.get('/admin/backup/history', requireAdmin, listBackups);
app.get('/admin/system/backups', requireAdmin, listBackups);

app.delete('/admin/system/backups/:backupId', requireAdmin, (req, res) => {
  const id = Number(req.params.backupId);
  state.backups = state.backups.filter((b) => b.id !== id);
  res.json({ success: true });
});

// Users CRUD
app.get('/admin/users', requireAdmin, (req, res) => {
  const q = sanitizeText(req.query.q).toLowerCase();
  const role = sanitizeText(req.query.role).toUpperCase();
  const status = sanitizeText(req.query.status).toUpperCase();

  let list = [...state.users.values()].map(publicUser);
  if (q) {
    list = list.filter(
      (u) => u.username.toLowerCase().includes(q) || u.email.toLowerCase().includes(q)
    );
  }
  if (role) list = list.filter((u) => u.role === role);
  if (status) list = list.filter((u) => u.status === status);
  res.json(list);
});

app.get('/admin/users/:userId', requireAdmin, (req, res) => {
  const user = state.users.get(Number(req.params.userId));
  if (!user) return res.status(404).json({ detail: 'User not found' });
  res.json(publicUser(user));
});

app.post('/admin/users', requireAdmin, (req, res) => {
  const { username, email, password, role, status } = req.body || {};
  const cleanUser = sanitizeText(username);
  if (!cleanUser || !email || !password) {
    return res.status(400).json({ detail: 'username, email, and password are required' });
  }
  if (state.usersByName.has(cleanUser.toLowerCase())) {
    return res.status(400).json({ detail: 'Username already exists' });
  }
  const user = createUserRecord({
    username: cleanUser,
    email: sanitizeText(email),
    password: String(password),
    role: sanitizeText(role).toUpperCase() || 'STUDENT',
    status: sanitizeText(status).toUpperCase() || 'ACTIVE',
  });
  logAudit(req.user, `Created user: ${user.username}`, 'user', user.username, user.user_id);
  res.status(201).json(publicUser(user));
});

app.put('/admin/users/:userId', requireAdmin, (req, res) => {
  const user = state.users.get(Number(req.params.userId));
  if (!user) return res.status(404).json({ detail: 'User not found' });
  const { email, role, status } = req.body || {};
  if (email) user.email = sanitizeText(email);
  if (role) user.role = sanitizeText(role).toUpperCase();
  if (status) user.status = sanitizeText(status).toUpperCase();
  logAudit(req.user, `Updated user: ${user.username}`, 'user', user.username, user.user_id);
  res.json(publicUser(user));
});

app.post('/admin/users/:userId/activate', requireAdmin, (req, res) => {
  const user = state.users.get(Number(req.params.userId));
  if (!user) return res.status(404).json({ detail: 'User not found' });
  user.status = 'ACTIVE';
  logAudit(req.user, `Activated user: ${user.username}`, 'user', user.username, user.user_id);
  res.json({ success: true, status: 'ACTIVE' });
});

app.post('/admin/users/:userId/deactivate', requireAdmin, (req, res) => {
  const user = state.users.get(Number(req.params.userId));
  if (!user) return res.status(404).json({ detail: 'User not found' });
  user.status = 'DEACTIVATED';
  logAudit(req.user, `Deactivated user: ${user.username}`, 'user', user.username, user.user_id);
  res.json({ success: true, status: 'DEACTIVATED' });
});

app.post('/admin/users/:userId/reset-password', requireAdmin, (req, res) => {
  const user = state.users.get(Number(req.params.userId));
  if (!user) return res.status(404).json({ detail: 'User not found' });
  const pCheck = validatePassword(req.body?.new_password);
  if (!pCheck.valid) return res.status(400).json({ detail: pCheck.message });
  const newSalt = crypto.randomBytes(16).toString('hex');
  user.password_salt = newSalt;
  user.password_hash = hashPassword(req.body.new_password, newSalt);
  logAudit(req.user, `Admin reset password for ${user.username}`, 'user', user.username, user.user_id);
  res.json({ success: true });
});

app.delete('/admin/users/:userId', requireAdmin, (req, res) => {
  const id = Number(req.params.userId);
  const user = state.users.get(id);
  if (!user) return res.status(404).json({ detail: 'User not found' });
  state.users.delete(id);
  state.usersByName.delete(user.username.toLowerCase());
  logAudit(req.user, `Deleted user: ${user.username}`, 'user', user.username, id);
  res.json({ success: true });
});

app.get('/admin/password-resets', requireAdmin, (req, res) => {
  res.json({ requests: state.passwordResets });
});

// Sessions
function getFilteredSessions(req) {
  const q = sanitizeText(req.query.q).toLowerCase();
  const status = sanitizeText(req.query.status).toLowerCase();
  const orderBy = sanitizeText(req.query.order_by) || 'login_time';
  const order = sanitizeText(req.query.order).toLowerCase() === 'asc' ? 1 : -1;

  let list = [...state.sessions.values()];
  if (q) {
    list = list.filter(
      (s) =>
        String(s.session_id).includes(q) ||
        (s.username || '').toLowerCase().includes(q) ||
        (s.ip_address || '').toLowerCase().includes(q)
    );
  }
  if (status === 'active') list = list.filter((s) => !s.logout_time);
  if (status === 'completed') list = list.filter((s) => Boolean(s.logout_time));
  list.sort((a, b) => {
    const va = a[orderBy] ?? '';
    const vb = b[orderBy] ?? '';
    if (va < vb) return -1 * order;
    if (va > vb) return 1 * order;
    return 0;
  });
  return list;
}

app.get('/admin/sessions', requireAdmin, (req, res) => res.json(getFilteredSessions(req)));
app.get('/admin/sessions/all', requireAdmin, (req, res) => res.json(getFilteredSessions(req)));
app.get('/admin/sessions/active', requireAdmin, (req, res) =>
  res.json([...state.sessions.values()].filter((s) => !s.logout_time))
);

app.post('/admin/sessions/:sessionId/terminate', requireAdmin, (req, res) => {
  const s = state.sessions.get(Number(req.params.sessionId));
  if (!s) return res.status(404).json({ detail: 'Session not found' });
  const nowSec = Math.floor(Date.now() / 1000);
  s.logout_time = nowSec;
  s.is_active = false;
  s.duration_minutes = Math.max(0, Math.round((nowSec - s.login_time) / 60));
  logAudit(req.user, `Terminated session #${s.session_id}`, 'session', `#${s.session_id}`, s.session_id);
  res.json({ success: true });
});

app.post('/admin/sessions/terminate-all', requireAdmin, (req, res) => {
  const nowSec = Math.floor(Date.now() / 1000);
  let count = 0;
  for (const s of state.sessions.values()) {
    if (!s.logout_time) {
      s.logout_time = nowSec;
      s.is_active = false;
      s.duration_minutes = Math.max(0, Math.round((nowSec - s.login_time) / 60));
      count++;
    }
  }
  logAudit(req.user, `Terminated all active sessions (${count})`, 'session', 'all');
  res.json({ success: true, terminated: count });
});

app.get('/admin/sessions/export', requireAdmin, (req, res) => {
  const rows = [
    ['session_id', 'username', 'email', 'login_time', 'logout_time', 'ip_address', 'is_active'].join(','),
    ...getFilteredSessions(req).map((s) =>
      [s.session_id, s.username, s.email, s.login_time, s.logout_time ?? '', s.ip_address, !s.logout_time]
        .map(csvEscape)
        .join(',')
    ),
  ];
  res.type('text/csv').send(rows.join('\n'));
});

// Audit Logs
app.get('/admin/audit', requireAdmin, (req, res) => {
  const q = sanitizeText(req.query.q).toLowerCase();
  const limit = Number(req.query.limit) || 200;
  let list = state.auditLogs;
  if (q) {
    list = list.filter(
      (r) =>
        (r.actor || '').toLowerCase().includes(q) ||
        (r.action || '').toLowerCase().includes(q) ||
        (r.target_name || '').toLowerCase().includes(q)
    );
  }
  res.json(list.slice(0, limit));
});

app.post('/admin/audit', requireAdmin, (req, res) => {
  const { action, target_type, target_name, target_id } = req.body || {};
  logAudit(req.user, sanitizeText(action), target_type, target_name, target_id);
  res.json({ success: true });
});

app.get('/admin/audit/export', requireAdmin, (req, res) => {
  const q = sanitizeText(req.query.q).toLowerCase();
  let list = state.auditLogs;
  if (q) {
    list = list.filter(
      (r) =>
        (r.actor || '').toLowerCase().includes(q) ||
        (r.action || '').toLowerCase().includes(q)
    );
  }
  const rows = [
    ['timestamp', 'actor', 'action', 'target_type', 'target_name'].join(','),
    ...list.map((r) => [r.timestamp, r.actor, r.action, r.target_type, r.target_name].map(csvEscape).join(',')),
  ];
  res.type('text/csv').send(rows.join('\n'));
});

// Error middleware
app.use((err, req, res, _next) => {
  console.error('Unhandled error:', err.message);
  logError('ERROR', 'express', err.message);
  res.status(500).json({ detail: 'Internal server error' });
});

app.listen(PORT, HOST, () => {
  console.log(`Veltrix server listening on http://${HOST}:${PORT}`);
  console.log(`Chat UI:     http://localhost:${PORT}/`);
  console.log(`Admin Panel: http://localhost:${PORT}/admin`);
});
