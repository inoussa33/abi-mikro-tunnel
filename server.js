const express = require('express');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

const FEDAPAY_SECRET_KEY = process.env.FEDAPAY_SECRET_KEY;
const FEDAPAY_WEBHOOK_SECRET = process.env.FEDAPAY_WEBHOOK_SECRET;
const FEDAPAY_API_BASE = process.env.FEDAPAY_API_BASE || 'https://api.fedapay.com/v1';

const subscriptionsByUser = new Map();
const processedEvents = new Set();

app.use(express.json({
  verify: (req, _res, buf) => {
    req.rawBody = buf;
  }
}));

app.use(express.static(path.join(__dirname)));

function verifySignature(rawBody, signatureHeader, secret) {
  if (!secret || !signatureHeader || !rawBody) return false;
  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const provided = String(signatureHeader).replace(/^sha256=/i, '').trim();
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(provided, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function fetchTransaction(transactionId) {
  const res = await fetch(`${FEDAPAY_API_BASE}/transactions/${transactionId}`, {
    headers: {
      'Authorization': `Bearer ${FEDAPAY_SECRET_KEY}`,
      'Content-Type': 'application/json'
    }
  });
  if (!res.ok) throw new Error(`FedaPay status ${res.status}`);
  const payload = await res.json();
  return payload.v1?.transaction || payload.transaction || payload;
}

app.post('/api/fedapay/webhook', async (req, res) => {
  try {
    const sig = req.headers['x-fedapay-signature'] || req.headers['fedapay-signature'];
    if (!verifySignature(req.rawBody, sig, FEDAPAY_WEBHOOK_SECRET)) {
      return res.status(401).json({ error: 'Signature invalide' });
    }

    const event = req.body || {};
    const eventId = event.id || `${event.name || 'evt'}_${event.entity?.id || ''}`;
    if (eventId && processedEvents.has(eventId)) {
      return res.status(200).json({ received: true, duplicate: true });
    }

    const txId = event.entity?.id || event.data?.id || event.entity?.transaction_id;
    if (!txId) return res.status(200).json({ received: true });

    const tx = await fetchTransaction(txId);
    if (tx.status !== 'approved') {
      return res.status(200).json({ received: true, activated: false, status: tx.status });
    }

    const meta = tx.custom_metadata || event.entity?.custom_metadata || {};
    if (meta.userId) {
      const days = meta.billingCycle === 'annual' ? 365 : 30;
      subscriptionsByUser.set(meta.userId, {
        active: true,
        planId: meta.planId || 'starter',
        routersAllowed: Number(meta.routerCount || 1),
        billingCycle: meta.billingCycle === 'annual' ? 'annual' : 'monthly',
        transactionId: tx.id,
        expiresAt: new Date(Date.now() + days * 86400000).toISOString()
      });
    }

    if (eventId) processedEvents.add(eventId);
    return res.status(200).json({ received: true, activated: true });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Erreur serveur' });
  }
});

app.get('/api/subscription/:userId', (req, res) => {
  const sub = subscriptionsByUser.get(req.params.userId);
  if (!sub || !sub.active || new Date(sub.expiresAt).getTime() <= Date.now()) {
    return res.json({ active: false, routersAllowed: 0 });
  }
  return res.json(sub);
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Server listening on ${PORT}`);
});