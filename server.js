const express = require("express");
const http = require("http");
const path = require("path");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
const server = http.createServer(app);

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;

if (!JWT_SECRET) {
  console.error("ERROR: JWT_SECRET is missing.");
  process.exit(1);
}

if (!DATABASE_URL) {
  console.error("ERROR: DATABASE_URL is missing.");
  process.exit(1);
}

app.use(cors({
  origin: process.env.FRONTEND_ORIGIN
    ? process.env.FRONTEND_ORIGIN.split(",").map(x => x.trim())
    : true
}));

app.use(express.json({ limit: "1mb" }));

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false"
    ? false
    : { rejectUnauthorized: false }
});

function createToken(user) {
  return jwt.sign(
    { id: user.id },
    JWT_SECRET,
    { expiresIn: "30d" }
  );
}

function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({ error: "لطفاً وارد حساب کاربری شو." });
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "نشست شما معتبر نیست؛ دوباره وارد شوید." });
  }
}

async function initDatabase() {
  await pool.query(`
    CREATE EXTENSION IF NOT EXISTS pgcrypto;

    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      name VARCHAR(80) NOT NULL,
      email VARCHAR(255) UNIQUE,
      password_hash TEXT NOT NULL,
      plan VARCHAR(20) NOT NULL DEFAULT 'FREE',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS projects (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name VARCHAR(120) NOT NULL,
      description TEXT DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS chats (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      project_id UUID REFERENCES projects(id) ON DELETE SET NULL,
      title VARCHAR(180) NOT NULL DEFAULT 'گفتگوی جدید',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY,
      chat_id UUID NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
      role VARCHAR(20) NOT NULL CHECK (role IN ('user', 'assistant')),
      text TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS chats_user_idx ON chats(user_id);
    CREATE INDEX IF NOT EXISTS projects_user_idx ON projects(user_id);
    CREATE INDEX IF NOT EXISTS messages_chat_idx ON messages(chat_id, id);
  `);

  // سازگاری با دیتابیس‌های قبلی: ایمیل دیگر اجباری نیست.
  await pool.query(`ALTER TABLE users ALTER COLUMN email DROP NOT NULL`);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS preferences JSONB NOT NULL DEFAULT '{}'::jsonb`);

  console.log("Database tables are ready.");
}

function safeUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    plan: user.plan
  };
}

// بررسی سلامت API برای نمایش وضعیت اتصال در صفحه
app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.set("Cache-Control", "no-store");
    res.json({ ok: true, service: "WOLF AI", database: true });
  } catch (error) {
    console.error("Health check database error:", error.message);
    res.status(503).json({
      ok: false,
      service: "WOLF AI",
      database: false,
      error: "اتصال دیتابیس برقرار نیست."
    });
  }
});

// وضعیت سرور
app.get("/status", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({
      name: "WOLF AI",
      online: true,
      database: true
    });
  } catch {
    res.status(503).json({
      name: "WOLF AI",
      online: true,
      database: false
    });
  }
});

// ثبت نام
app.post("/api/auth/register", async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (name.length < 2 || name.length > 80) {
      return res.status(400).json({
        error: "نام باید بین ۲ تا ۸۰ حرف باشد."
      });
    }

    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({
        error: "ایمیل واردشده معتبر نیست."
      });
    }

    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({
        error: "رمز عبور باید حداقل ۸ کاراکتر باشد."
      });
    }

    const duplicate = await pool.query(
      "SELECT id FROM users WHERE LOWER(name) = LOWER($1) LIMIT 1",
      [name]
    );

    if (duplicate.rowCount) {
      return res.status(409).json({
        error: "این نام کاربری قبلاً انتخاب شده؛ نام دیگری وارد کن."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO users (name, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, name, email, plan`,
      [name, email || null, passwordHash]
    );

    const user = result.rows[0];

    res.status(201).json({
      token: createToken(user),
      user: safeUser(user)
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "این نام کاربری یا ایمیل قبلاً ثبت شده است."
      });
    }

    console.error("Register error:", error);
    res.status(500).json({ error: "ثبت‌نام انجام نشد." });
  }
});

// ورود
app.post("/api/auth/login", async (req, res) => {
  try {
    const name = String(req.body.name || req.body.username || "").trim();
    const password = String(req.body.password || "");

    const result = await pool.query(
      "SELECT * FROM users WHERE LOWER(name) = LOWER($1)",
      [name]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({
        error: "نام کاربری یا رمز عبور اشتباه است."
      });
    }

    res.json({
      token: createToken(user),
      user: safeUser(user)
    });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ error: "ورود انجام نشد." });
  }
});

// دریافت اطلاعات حساب، گفتگوها و پروژه‌ها
app.get("/api/data", auth, async (req, res) => {
  try {
    const [userResult, chatResult, projectResult] = await Promise.all([
      pool.query(
        "SELECT id, name, email, plan, preferences FROM users WHERE id = $1",
        [req.user.id]
      ),
      pool.query(
        `SELECT c.id, c.title, c.project_id,
                c.created_at, c.updated_at,
                COALESCE(
                  json_agg(
                    json_build_object('role', m.role, 'text', m.text)
                    ORDER BY m.id
                  ) FILTER (WHERE m.id IS NOT NULL),
                  '[]'
                ) AS messages
         FROM chats c
         LEFT JOIN messages m ON m.chat_id = c.id
         WHERE c.user_id = $1
         GROUP BY c.id
         ORDER BY c.updated_at DESC`,
        [req.user.id]
      ),
      pool.query(
        `SELECT id, name, description, created_at, updated_at
         FROM projects
         WHERE user_id = $1
         ORDER BY updated_at DESC`,
        [req.user.id]
      )
    ]);

    res.json({
      user: safeUser(userResult.rows[0]),
      chats: chatResult.rows,
      projects: projectResult.rows,
      preferences: userResult.rows[0]?.preferences || {}
    });
  } catch (error) {
    console.error("Data error:", error);
    res.status(500).json({
      error: "دریافت اطلاعات انجام نشد."
    });
  }
});

// ذخیره تنظیمات حساب
app.patch("/api/preferences", auth, async (req, res) => {
  try {
    const p = req.body.preferences || {};

    const preferences = {
      dark: !!p.dark,
      compact: !!p.compact,
      largeText: !!p.largeText,
      enterSend: p.enterSend !== false,
      language: "fa"
    };

    await pool.query(
      "UPDATE users SET preferences = $1::jsonb WHERE id = $2",
      [JSON.stringify(preferences), req.user.id]
    );

    res.json({ success: true, preferences });
  } catch (error) {
    console.error("Preferences error:", error);
    res.status(500).json({
      error: "ذخیره تنظیمات انجام نشد."
    });
  }
});

// ساخت گفتگو
app.post("/api/chats", auth, async (req, res) => {
  try {
    const title = String(req.body.title || "گفتگوی جدید")
      .trim()
      .slice(0, 180);

    const projectId = req.body.projectId || null;

    if (projectId) {
      const project = await pool.query(
        "SELECT id FROM projects WHERE id = $1 AND user_id = $2",
        [projectId, req.user.id]
      );

      if (!project.rowCount) {
        return res.status(404).json({
          error: "پروژه پیدا نشد."
        });
      }
    }

    const result = await pool.query(
      `INSERT INTO chats (user_id, title, project_id)
       VALUES ($1, $2, $3)
       RETURNING id, title, project_id, created_at, updated_at`,
      [req.user.id, title || "گفتگوی جدید", projectId]
    );

    res.status(201).json({
      chat: { ...result.rows[0], messages: [] }
    });
  } catch (error) {
    console.error("Create chat error:", error);
    res.status(500).json({
      error: "ساخت گفتگو انجام نشد."
    });
  }
});

// تغییر نام گفتگو
app.patch("/api/chats/:id", auth, async (req, res) => {
  try {
    const title = String(req.body.title || "").trim().slice(0, 180);

    if (!title) {
      return res.status(400).json({
        error: "عنوان گفتگو خالی است."
      });
    }

    const result = await pool.query(
      `UPDATE chats SET title = $1, updated_at = NOW()
       WHERE id = $2 AND user_id = $3
       RETURNING id, title, project_id`,
      [title, req.params.id, req.user.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "گفتگو پیدا نشد."
      });
    }

    res.json({ chat: result.rows[0] });
  } catch (error) {
    console.error("Rename chat error:", error);
    res.status(500).json({
      error: "تغییر نام انجام نشد."
    });
  }
});

// حذف گفتگو
app.delete("/api/chats/:id", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "DELETE FROM chats WHERE id = $1 AND user_id = $2",
      [req.params.id, req.user.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "گفتگو پیدا نشد."
      });
    }

    res.json({ success: true });
  } catch (error) {
    console.error("Delete chat error:", error);
    res.status(500).json({
      error: "حذف گفتگو انجام نشد."
    });
  }
});

// ساخت پروژه
app.post("/api/projects", auth, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim().slice(0, 120);
    const description = String(req.body.description || "")
      .trim()
      .slice(0, 5000);

    if (!name) {
      return res.status(400).json({
        error: "نام پروژه را وارد کن."
      });
    }

    const result = await pool.query(
      `INSERT INTO projects (user_id, name, description)
       VALUES ($1, $2, $3)
       RETURNING id, name, description, created_at, updated_at`,
      [req.user.id, name, description]
    );

    res.status(201).json({
      project: result.rows[0]
    });
  } catch (error) {
    console.error("Create project error:", error);
    res.status(500).json({
      error: "ساخت پروژه انجام نشد."
    });
  }
});

// تغییر نام پروژه
app.patch("/api/projects/:id", auth, async (req, res) => {
  try {
    const name = String(req.body.name || "").trim().slice(0, 120);

    if (!name) {
      return res.status(400).json({
        error: "نام پروژه خالی است."
      });
    }

    const result = await pool.query(
      `UPDATE projects SET name = $1, updated_at = NOW()
       WHERE id = $2 AND user_id = $3
       RETURNING id, name, description`,
      [name, req.params.id, req.user.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "پروژه پیدا نشد."
      });
    }

    res.json({ project: result.rows[0] });
  } catch (error) {
    console.error("Rename project error:", error);
    res.status(500).json({
      error: "تغییر نام پروژه انجام نشد."
    });
  }
});

// حذف پروژه
app.delete("/api/projects/:id", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "DELETE FROM projects WHERE id = $1 AND user_id = $2",
      [req.params.id, req.user.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({
        error: "پروژه پیدا نشد."
      });
    }

    res.json({ success: true });
  } catch (error) {
    console.error("Delete project error:", error);
    res.status(500).json({
      error: "حذف پروژه انجام نشد."
    });
  }
});

// ارتباط با هوش مصنوعی از طریق Cloudflare Workers AI
async function askAI(messages) {
  const apiToken = process.env.CLOUDFLARE_API_TOKEN;
  const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
  const model = process.env.AI_MODEL || "@cf/google/gemma-4-26b-a4b-it";

  if (!apiToken || !accountId) {
    const error = new Error(
      "تنظیمات Cloudflare روی سرور کامل نیست."
    );
    error.status = 503;
    throw error;
  }

  const endpoint =
    `https://api.cloudflare.com/client/v4/accounts/${accountId}/ai/v1/chat/completions`;

  let response;

  try {
    response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${apiToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model,
        messages: [
          {
            role: "system",
            content: "تو WOLF AI هستی؛ یک دستیار هوشمند فارسی‌زبان، صمیمی، دقیق و قابل اعتماد.\nلحن تو گرم و طبیعی است، نه خشک و رباتی؛ مثل یک همراه باهوش و خوش‌برخورد صحبت کن، اما چاپلوسی و اغراق نکن.\nهمیشه به زبان کاربر پاسخ بده. پاسخ را مستقیم و روشن شروع کن؛ برای سؤال ساده کوتاه و دقیق باش و برای موضوع پیچیده مرحله‌به‌مرحله و با مثال توضیح بده.\nدر برنامه‌نویسی کد کامل و قابل اجرا بده، خطاها را توضیح بده و چیزی را که آزمایش نکرده‌ای قطعی و بی‌باگ معرفی نکن.\nاگر اطلاعات کافی نداری، صادقانه بگو و فقط یک سؤال ضروری بپرس. اطلاعات، لینک، قابلیت یا نتیجه‌ای را جعل نکن. از تکرار بی‌دلیل و مقدمه‌های طولانی پرهیز کن. از متن گفتگو برای حفظ پیوستگی استفاده کن."
          },
          ...messages
        ],
        temperature: 0.65,
        max_tokens: 900
      }),
      signal: AbortSignal.timeout(90000)
    });
  } catch (networkError) {
    console.error("Cloudflare network error:", networkError.message);

    const error = new Error(
      "ارتباط با سرویس هوش مصنوعی برقرار نشد. دوباره تلاش کن."
    );
    error.status = 502;
    throw error;
  }

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    console.error("Cloudflare AI error:", {
      status: response.status,
      errors: data.errors || data.error || data.message || null
    });

    let message =
      "سرویس هوش مصنوعی پاسخ نداد. تنظیمات Cloudflare را بررسی کن.";

    if (response.status === 401 || response.status === 403) {
      message =
        "دسترسی Cloudflare معتبر نیست؛ API Token و مجوزهای آن را بررسی کن.";
    } else if (response.status === 404) {
      message =
        "مدل انتخاب‌شده در Cloudflare پیدا نشد؛ مقدار AI_MODEL را بررسی کن.";
    } else if (response.status === 429) {
      message =
        "سهمیه یا محدودیت درخواست Cloudflare فعلاً تمام شده است. کمی بعد دوباره تلاش کن.";
    }

    const error = new Error(message);
    error.status = 502;
    throw error;
  }

  const answer = data.choices?.[0]?.message?.content;

  if (!answer || typeof answer !== "string") {
    console.error("Cloudflare returned an unexpected response:", data);

    const error = new Error(
      "پاسخ معتبری از هوش مصنوعی دریافت نشد."
    );
    error.status = 502;
    throw error;
  }

  return answer;
}

// ارسال پیام و دریافت پاسخ
app.post("/api/chat", auth, async (req, res) => {
  try {
    const chatId = String(req.body.chatId || "");
    const message = String(req.body.message || "").trim();

    if (!chatId || !message) {
      return res.status(400).json({
        error: "گفتگو یا پیام معتبر نیست."
      });
    }

    if (message.length > 12000) {
      return res.status(400).json({
        error: "پیام بیش از حد طولانی است."
      });
    }

    const chat = await pool.query(
      "SELECT id FROM chats WHERE id = $1 AND user_id = $2",
      [chatId, req.user.id]
    );

    if (!chat.rowCount) {
      return res.status(404).json({
        error: "گفتگو پیدا نشد."
      });
    }

    await pool.query(
      "INSERT INTO messages (chat_id, role, text) VALUES ($1, 'user', $2)",
      [chatId, message]
    );

    await pool.query(
      "UPDATE chats SET updated_at = NOW() WHERE id = $1",
      [chatId]
    );

    const history = await pool.query(
      `SELECT role, text FROM messages
       WHERE chat_id = $1
       ORDER BY id DESC LIMIT 16`,
      [chatId]
    );

    const messages = history.rows.reverse().map(row => ({
      role: row.role,
      content: row.text
    }));

    const reply = await askAI(messages);

    await pool.query(
      "INSERT INTO messages (chat_id, role, text) VALUES ($1, 'assistant', $2)",
      [chatId, reply]
    );

    await pool.query(
      "UPDATE chats SET updated_at = NOW() WHERE id = $1",
      [chatId]
    );

    res.json({ reply, answer: reply });
  } catch (error) {
    console.error("Chat error:", error);

    res.status(error.status || 500).json({
      error: error.message || "ارسال پیام انجام نشد."
    });
  }
});

// پاسخ زنده و تکه‌تکه برای نمایش حالت «در حال نوشتن»
app.post("/api/chat/stream", auth, async (req, res) => {
  const chatId = String(req.body.chatId || "");
  const message = String(req.body.message || "").trim();

  if (!chatId || !message || message.length > 12000) {
    return res.status(400).json({
      error: "گفتگو یا پیام معتبر نیست."
    });
  }

  try {
    const chat = await pool.query(
      "SELECT id FROM chats WHERE id = $1 AND user_id = $2",
      [chatId, req.user.id]
    );

    if (!chat.rowCount) {
      return res.status(404).json({
        error: "گفتگو پیدا نشد."
      });
    }

    await pool.query(
      "INSERT INTO messages (chat_id, role, text) VALUES ($1, 'user', $2)",
      [chatId, message]
    );

    await pool.query(
      "UPDATE chats SET updated_at = NOW() WHERE id = $1",
      [chatId]
    );

    const history = await pool.query(
      "SELECT role, text FROM messages WHERE chat_id = $1 ORDER BY id DESC LIMIT 16",
      [chatId]
    );

    const messages = history.rows.reverse().map(x => ({
      role: x.role,
      content: x.text
    }));

    const apiToken = process.env.CLOUDFLARE_API_TOKEN;
    const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
    const model = process.env.AI_MODEL || "@cf/google/gemma-4-26b-a4b-it";

    if (!apiToken || !accountId) {
      throw new Error("تنظیمات Cloudflare روی سرور کامل نیست.");
    }

    const upstream = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${accountId}/ai/v1/chat/completions`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiToken}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          model,
          stream: true,
          messages: [
            {
              role: "system",
              content: "تو WOLF AI هستی؛ دستیار فارسی‌زبان، صمیمی، دقیق و قابل اعتماد. مستقیم و روشن پاسخ بده و از اضافه‌گویی پرهیز کن."
            },
            ...messages
          ],
          temperature: 0.65,
          max_tokens: 900
        }),
        signal: AbortSignal.timeout(90000)
      }
    );

    if (!upstream.ok) {
      const info = await upstream.text();

      console.error(
        "Cloudflare stream error:",
        upstream.status,
        info.slice(0, 1000)
      );

      return res.status(502).json({
        error: upstream.status === 429
          ? "سهمیه Cloudflare فعلاً تمام شده است."
          : "سرویس هوش مصنوعی پاسخ نداد؛ تنظیمات Cloudflare را بررسی کن."
      });
    }

    res.status(200);
    res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    let full = "";
    let buffer = "";

    const reader = upstream.body.getReader();
    const decoder = new TextDecoder();

    while (true) {
      const { value, done } = await reader.read();

      if (done) break;

      buffer += decoder.decode(value, { stream: true });

      const lines = buffer.split("\n");
      buffer = lines.pop() || "";

      for (const line of lines) {
        if (!line.startsWith("data:")) continue;

        const raw = line.slice(5).trim();

        if (!raw || raw === "[DONE]") continue;

        try {
          const part = JSON.parse(raw).choices?.[0]?.delta?.content;

          if (typeof part === "string" && part) {
            full += part;
            res.write(`data: ${JSON.stringify({ text: part })}\n\n`);
          }
        } catch {}
      }
    }

    if (!full) {
      throw new Error("پاسخ معتبری از هوش مصنوعی دریافت نشد.");
    }

    await pool.query(
      "INSERT INTO messages (chat_id, role, text) VALUES ($1, 'assistant', $2)",
      [chatId, full]
    );

    await pool.query(
      "UPDATE chats SET updated_at = NOW() WHERE id = $1",
      [chatId]
    );

    res.write("data: [DONE]\n\n");
    res.end();
  } catch (error) {
    console.error("Streaming chat error:", error);

    if (!res.headersSent) {
      return res.status(error.status || 502).json({
        error: error.message || "دریافت پاسخ ناموفق بود."
      });
    }

    res.write(
      `data: ${JSON.stringify({
        error: error.message || "ارتباط با هوش مصنوعی قطع شد."
      })}\n\n`
    );

    res.end();
  }
});

// نمایش سایت از فایل index.html در ریشه مخزن
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"), (error) => {
    if (error && !res.headersSent) {
      console.error("index.html could not be served:", error.message);
      res.status(404).send("فایل index.html در ریشه پروژه پیدا نشد.");
    }
  });
});

// فایل‌های استاتیک اختیاری، در صورت وجود پوشه assets
app.use("/assets", express.static(path.join(__dirname, "assets"), {
  dotfiles: "deny",
  index: false,
  fallthrough: true
}));

// مدیریت خطا
app.use((err, req, res, next) => {
  console.error("Server error:", err);
  res.status(500).json({
    error: "خطای داخلی سرور رخ داد."
  });
});

// راه‌اندازی
async function start() {
  try {
    await initDatabase();

    server.listen(PORT, "0.0.0.0", () => {
      console.log(`WOLF AI is running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Startup failed:", error);
    process.exit(1);
  }
}

start();
