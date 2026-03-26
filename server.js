import express from "express";
import nodemailer from "nodemailer";

const app = express();
const port = process.env.PORT || 3000;

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));

const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || "";
const ALERT_EMAIL_TO = process.env.ALERT_EMAIL_TO || "";
const ALERT_EMAIL_FROM = process.env.ALERT_EMAIL_FROM || "";
const SMTP_HOST = process.env.SMTP_HOST || "";
const SMTP_PORT = Number(process.env.SMTP_PORT || 587);
const SMTP_USER = process.env.SMTP_USER || "";
const SMTP_PASS = process.env.SMTP_PASS || "";
const COOLDOWN_MS = Number(process.env.COOLDOWN_MS || 60000);

let lastAlertAt = 0;
let lastEvent = null;

function isAuthorized(req) {
  if (!WEBHOOK_SECRET) return true;

  const headerSecret = req.get("x-webhook-secret") || "";
  const querySecret = typeof req.query.secret === "string" ? req.query.secret : "";
  return headerSecret === WEBHOOK_SECRET || querySecret === WEBHOOK_SECRET;
}

function shouldSuppress() {
  const now = Date.now();
  if (now - lastAlertAt < COOLDOWN_MS) {
    return true;
  }
  lastAlertAt = now;
  return false;
}

function createTransporter() {
  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS || !ALERT_EMAIL_FROM || !ALERT_EMAIL_TO) {
    return null;
  }

  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: SMTP_PORT === 465,
    auth: {
      user: SMTP_USER,
      pass: SMTP_PASS,
    },
  });
}

async function sendEmailAlert(eventData) {
  const transporter = createTransporter();
  if (!transporter) {
    console.log("Email not configured. Event logged only.");
    return;
  }

  const subject = `ETB monitor alert`;
  const body = `
Time: ${new Date().toLocaleString()}
URL: ${eventData.url}
Message: ${eventData.message}
`;

  await transporter.sendMail({
    from: ALERT_EMAIL_FROM,
    to: ALERT_EMAIL_TO,
    subject,
    text: body,
  });
}

app.get("/", (req, res) => {
  res.send("ETB monitor running");
});

app.post("/webhook", async (req, res) => {
  if (!isAuthorized(req)) {
    return res.status(401).send("Unauthorized");
  }

  const suppressed = shouldSuppress();

  const eventData = {
    url: req.body?.url || "https://www.pokemoncenter.com/category/elite-trainer-box",
    message: "Change detected",
  };

  lastEvent = eventData;

  if (!suppressed) {
    await sendEmailAlert(eventData);
  }

  res.send("ok");
});

app.listen(port, () => {
  console.log(`Server running on port ${port}`);
});