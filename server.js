import express from "express";
import crypto from "crypto";
import "dotenv/config.js";
import { makeOmni } from "./src/omni.js";

const app = express();
app.use(express.json({ type: "*/*" }));

// Verify Shopify webhook HMAC
function verifyShopifyWebhook(req) {
  const hmacHeader = req.get("X-Shopify-Hmac-Sha256");
  const body = JSON.stringify(req.body);
  const hash = crypto
    .createHmac("sha256", process.env.SHOPIFY_WEBHOOK_SECRET)
    .update(body, "utf8")
    .digest("base64");

  return crypto.timingSafeEqual(Buffer.from(hmacHeader || ""), Buffer.from(hash));
}

// Handle webhooks
app.post("/webhook/:topic", async (req, res) => {
  try {
    if (!verifyShopifyWebhook(req)) {
      return res.status(401).send("Invalid HMAC");
    }

    const topic = req.params.topic;
    const data = req.body;
    const omni = makeOmni();

    console.log(`Webhook received: ${topic}`);

    // Ingest into Omni
    const resOmni = await omni.ingest(topic, { received_at: new Date(), payload: data });

    res.status(200).json({ ok: true, omni: resOmni });
  } catch (err) {
    console.error("Webhook error:", err);
    res.status(500).json({ ok: false, error: err.message });
  }
});

// Health check
app.get("/health", (req, res) => {
  res.json({ ok: true, time: new Date() });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`LuckieeYou webhook server running on port ${PORT}`);
});
