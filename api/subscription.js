const postgres = require('postgres');
const crypto = require('crypto');

// Connect to Supabase using the connection pooler URI
const sql = postgres(process.env.DATABASE_URL, {
  ssl: 'require',
});

// Feature flags per tier (keep in sync with your logic)
const TIER_FEATURES = {
  free: {
    advanced_analytics: false,
    export_pdf: false,
    priority_support: false,
    premium_features: false,
    premium_data: false,
  },
  basic: {
    advanced_analytics: false,
    export_pdf: false,
    priority_support: false,
    premium_features: false,
    premium_data: false,
  },
  premium: {
    advanced_analytics: true,
    export_pdf: true,
    priority_support: true,
    premium_features: true,
    premium_data: true,
  },
  enterprise: {
    advanced_analytics: true,
    export_pdf: true,
    priority_support: true,
    premium_features: true,
    premium_data: true,
  },
};

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

async function getUserFromToken(token) {
  if (!token) return null;
  const hash = hashToken(token);
  const users = await sql`
    SELECT u.id, u.email, t.scopes
    FROM user_tokens t
    JOIN users u ON u.id = t.user_id
    WHERE t.token_hash = ${hash}
  `;
  if (users.length === 0) return null;

  // Update last_used in background (no need to await)
  sql`UPDATE user_tokens SET last_used = now() WHERE token_hash = ${hash}`.catch(console.error);

  return users[0];
}

function getFeaturesForUser(subscription) {
  const base = TIER_FEATURES[subscription.tier] || TIER_FEATURES.free;
  const overrides = subscription.features_override || {};
  return { ...base, ...overrides };
}

module.exports = async (req, res) => {
  // CORS headers (also handled by vercel.json for preflight, but here for actual requests)
  res.setHeader('Access-Control-Allow-Origin', 'https://claude.ai');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');

  // Only GET allowed
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'method_not_allowed' });
  }

  try {
    // 1. Extract token
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        error: 'unauthorized',
        message: 'Missing or malformed Authorization header. Use: Bearer <token>',
      });
    }
    const token = authHeader.split(' ')[1];

    const user = await getUserFromToken(token);
    if (!user) {
      return res.status(401).json({
        error: 'unauthorized',
        message: 'The access token is invalid or expired.',
      });
    }

    // Check scope (optional)
    if (!user.scopes.includes('read:subscription')) {
      return res.status(403).json({
        error: 'forbidden',
        message: 'Token does not have the required scope.',
      });
    }

    // 2. Fetch subscription
    const subs = await sql`
      SELECT tier, status, expires_at, features_override
      FROM subscriptions
      WHERE user_id = ${user.id}
    `;

    if (subs.length === 0) {
      // No subscription row → treat as free/none
      return res.json({
        status: 'none',
        tier: 'free',
        features: TIER_FEATURES.free,
        expires_at: null,
        user: { id: user.id, email: user.email },
      });
    }

    const sub = subs[0];
    const features = getFeaturesForUser(sub);

    return res.json({
      status: sub.status,
      tier: sub.tier,
      features,
      expires_at: sub.expires_at ? sub.expires_at.toISOString() : null,
      user: { id: user.id, email: user.email },
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'internal_server_error', message: 'Something went wrong' });
  }
};
