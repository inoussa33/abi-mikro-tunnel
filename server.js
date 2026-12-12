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
  if (!FEDAPAY_SECRET_KEY) {
    throw new Error('FEDAPAY_SECRET_KEY manquante dans Render');
  }
  const res = await fetch(`${FEDAPAY_API_BASE}/transactions/${transactionId}`, {
    headers: {
      'Authorization': `Bearer ${FEDAPAY_SECRET_KEY}`,
      'Content-Type': 'application/json'
    }
  });
  if (!res.ok) throw new Error(`Erreur API FedaPay : ${res.status}`);
  const payload = await res.json();
  return payload.v1?.transaction || payload.transaction || payload;
}

function activateUserSub(userId, planId, routerCount, billingCycle, transactionId) {
  const days = billingCycle === 'annual' ? 365 : 30;
  const sub = {
    active: true,
    planId: planId || 'starter',
    routersAllowed: Number(routerCount || 1),
    billingCycle: billingCycle === 'annual' ? 'annual' : 'monthly',
    transactionId: transactionId || null,
    expiresAt: new Date(Date.now() + days * 86400000).toISOString()
  };
  subscriptionsByUser.set(String(userId).toLowerCase(), sub);
  return sub;
}

// Webhook officiel FedaPay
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
      activateUserSub(meta.userId, meta.planId, meta.routerCount, meta.billingCycle, tx.id);
    }

    if (eventId) processedEvents.add(eventId);
    return res.status(200).json({ received: true, activated: true });
  } catch (err) {
    console.error('Webhook error:', err);
    return res.status(500).json({ error: 'Erreur serveur' });
  }
});

// Vérification immédiate après retour de paiement FedaPay
app.post('/api/verify-payment', async (req, res) => {
  try {
    const { transactionId, userId, planId, routerCount, billingCycle } = req.body || {};
    if (!transactionId || !userId) {
      return res.status(400).json({ active: false, error: 'Données manquantes' });
    }
    const tx = await fetchTransaction(transactionId);
    if (tx.status === 'approved') {
      const meta = tx.custom_metadata || {};
      const sub = activateUserSub(
        meta.userId || userId,
        meta.planId || planId,
        meta.routerCount || routerCount,
        meta.billingCycle || billingCycle,
        tx.id
      );
      return res.json(sub);
    }
    return res.json({ active: false, status: tx.status });
  } catch (err) {
    console.error('Verify payment error:', err);
    return res.status(500).json({ active: false, error: err.message });
  }
});

// Consulter l'état de l'abonnement
app.get('/api/subscription/:userId', (req, res) => {
  const email = String(req.params.userId || '').toLowerCase();
  const sub = subscriptionsByUser.get(email);
  if (!sub || !sub.active || new Date(sub.expiresAt).getTime() <= Date.now()) {
    return res.json({ active: false, routersAllowed: 0 });
  }
  return res.json(sub);
});

app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Abi Mikro Tunnel actif sur le port ${PORT}`);
});
