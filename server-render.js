const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());

// Database
const DB_PATH = process.env.DATABASE_URL || 'database.db';
const db = new sqlite3.Database(DB_PATH);

const dbRun = (sql, params = []) => new Promise((resolve, reject) => {
  db.run(sql, params, function(err) {
    if (err) reject(err);
    else resolve(this);
  });
});

const dbGet = (sql, params = []) => new Promise((resolve, reject) => {
  db.get(sql, params, (err, row) => {
    if (err) reject(err);
    else resolve(row);
  });
});

const dbAll = (sql, params = []) => new Promise((resolve, reject) => {
  db.all(sql, params, (err, rows) => {
    if (err) reject(err);
    else resolve(rows);
  });
});

// Init DB
const initDatabase = async () => {
  await dbRun(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    organisation TEXT NOT NULL,
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  
  await dbRun(`CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY,
    userId INTEGER NOT NULL,
    type TEXT CHECK(type IN ('recette', 'depense')),
    date DATE NOT NULL,
    description TEXT NOT NULL,
    montant REAL NOT NULL,
    categorie TEXT NOT NULL,
    notes TEXT,
    recurrence TEXT DEFAULT 'non',
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(userId) REFERENCES users(id)
  )`);
  
  await dbRun(`CREATE TABLE IF NOT EXISTS members (
    id INTEGER PRIMARY KEY,
    userId INTEGER NOT NULL,
    nom TEXT NOT NULL,
    prenom TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT,
    adresse TEXT,
    cotisation REAL NOT NULL,
    dateAdmission DATE NOT NULL,
    status TEXT DEFAULT 'actif',
    cotisationPayee BOOLEAN DEFAULT 0,
    datePayement DATE,
    notes TEXT,
    createdAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(userId) REFERENCES users(id)
  )`);
  
  await dbRun(`CREATE TABLE IF NOT EXISTS budgets (
    id INTEGER PRIMARY KEY,
    userId INTEGER NOT NULL,
    nom TEXT NOT NULL,
    montant REAL NOT NULL,
    categorie TEXT NOT NULL,
    periode TEXT DEFAULT 'annuel',
    dateCreation DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(userId) REFERENCES users(id)
  )`);
};

initDatabase();

const JWT_SECRET = process.env.JWT_SECRET || 'gestion-association-secret-2024';

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.sendStatus(401);
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
};

// AUTH
app.post('/api/auth/register', async (req, res) => {
  try {
    const { email, password, organisation } = req.body;
    if (!email || !password || !organisation) {
      return res.status(400).json({ error: 'Champs requis' });
    }
    const hashedPassword = await bcrypt.hash(password, 10);
    await dbRun(
      'INSERT INTO users (email, password, organisation) VALUES (?, ?, ?)',
      [email, hashedPassword, organisation]
    );
    res.status(201).json({ message: 'Inscription réussie' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await dbGet('SELECT * FROM users WHERE email = ?', [email]);
    if (!user) return res.status(401).json({ error: 'Identifiants invalides' });
    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) return res.status(401).json({ error: 'Identifiants invalides' });
    const token = jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ token, user: { id: user.id, email: user.email, organisation: user.organisation } });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// TRANSACTIONS
app.get('/api/transactions', authenticateToken, async (req, res) => {
  try {
    const transactions = await dbAll(
      'SELECT * FROM transactions WHERE userId = ? ORDER BY date DESC',
      [req.user.userId]
    );
    res.json(transactions);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/transactions', authenticateToken, async (req, res) => {
  try {
    const { type, date, description, montant, categorie, notes, recurrence } = req.body;
    const result = await dbRun(
      'INSERT INTO transactions (userId, type, date, description, montant, categorie, notes, recurrence) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [req.user.userId, type, date, description, montant, categorie, notes || '', recurrence || 'non']
    );
    res.status(201).json({ id: result.lastID });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/transactions/:id', authenticateToken, async (req, res) => {
  try {
    await dbRun(
      'DELETE FROM transactions WHERE id = ? AND userId = ?',
      [req.params.id, req.user.userId]
    );
    res.json({ ok: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// MEMBERS
app.get('/api/members', authenticateToken, async (req, res) => {
  try {
    const members = await dbAll(
      'SELECT * FROM members WHERE userId = ? ORDER BY nom ASC',
      [req.user.userId]
    );
    res.json(members);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/members', authenticateToken, async (req, res) => {
  try {
    const { nom, prenom, email, phone, adresse, cotisation, dateAdmission, status } = req.body;
    const result = await dbRun(
      'INSERT INTO members (userId, nom, prenom, email, phone, adresse, cotisation, dateAdmission, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [req.user.userId, nom, prenom, email, phone || '', adresse || '', cotisation, dateAdmission, status || 'actif']
    );
    res.status(201).json({ id: result.lastID });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/members/:id', authenticateToken, async (req, res) => {
  try {
    await dbRun(
      'DELETE FROM members WHERE id = ? AND userId = ?',
      [req.params.id, req.user.userId]
    );
    res.json({ ok: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// BUDGETS
app.get('/api/budgets', authenticateToken, async (req, res) => {
  try {
    const budgets = await dbAll(
      'SELECT * FROM budgets WHERE userId = ?',
      [req.user.userId]
    );
    res.json(budgets);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/budgets', authenticateToken, async (req, res) => {
  try {
    const { nom, montant, categorie, periode } = req.body;
    const result = await dbRun(
      'INSERT INTO budgets (userId, nom, montant, categorie, periode) VALUES (?, ?, ?, ?, ?)',
      [req.user.userId, nom, montant, categorie, periode || 'annuel']
    );
    res.status(201).json({ id: result.lastID });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/budgets/:id', authenticateToken, async (req, res) => {
  try {
    await dbRun(
      'DELETE FROM budgets WHERE id = ? AND userId = ?',
      [req.params.id, req.user.userId]
    );
    res.json({ ok: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// FRONTEND
app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Gestion Comptable - Croix-Rouge</title>
  <script src="https://unpkg.com/react@18/umd/react.production.min.js"></script>
  <script src="https://unpkg.com/react-dom@18/umd/react-dom.production.min.js"></script>
  <script src="https://unpkg.com/@babel/standalone/babel.min.js"></script>
  <script src="https://cdn.tailwindcss.com"></script>
  <style>
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; }
    .logo { width: 40px; height: 40px; }
  </style>
</head>
<body>
  <div id="root"></div>
  <script type="text/babel">
    const API = '';
    const { useState, useEffect } = React;

    function Login({ onLogin }) {
      const [email, setEmail] = useState('');
      const [password, setPassword] = useState('');
      const [isLogin, setIsLogin] = useState(true);
      const [error, setError] = useState('');
      const [loading, setLoading] = useState(false);

      const submit = async (e) => {
        e.preventDefault();
        setLoading(true);
        try {
          const endpoint = isLogin ? '/api/auth/login' : '/api/auth/register';
          const body = isLogin 
            ? { email, password }
            : { email, password, organisation: 'Croix-Rouge Genevoise' };
          
          const res = await fetch(\`\${API}\${endpoint}\`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
          });
          
          if (!res.ok) {
            const data = await res.json();
            throw new Error(data.error || 'Erreur');
          }
          
          const data = await res.json();
          if (isLogin) {
            localStorage.setItem('token', data.token);
            localStorage.setItem('user', JSON.stringify(data.user));
            onLogin(data.token);
          } else {
            alert('Inscription réussie! Connecte-toi maintenant');
            setIsLogin(true);
            setEmail('');
            setPassword('');
          }
        } catch (err) {
          setError(err.message);
        } finally {
          setLoading(false);
        }
      };

      return (
        <div className="min-h-screen bg-gradient-to-br from-slate-900 to-red-900 flex items-center justify-center p-4">
          <div className="bg-slate-800 p-8 rounded-lg max-w-md w-full shadow-2xl">
            <h1 className="text-4xl font-bold text-white mb-8 text-center">🏥 Gestion Comptable</h1>
            <p className="text-slate-300 text-center mb-6 text-sm">Croix-Rouge Genevoise</p>
            
            <form onSubmit={submit} className="space-y-4">
              <input 
                type="email" 
                value={email} 
                onChange={(e) => setEmail(e.target.value)} 
                placeholder="Email" 
                className="w-full bg-slate-700 text-white px-4 py-2 rounded border border-slate-600 focus:border-red-500 outline-none" 
                required 
              />
              <input 
                type="password" 
                value={password} 
                onChange={(e) => setPassword(e.target.value)} 
                placeholder="Mot de passe" 
                className="w-full bg-slate-700 text-white px-4 py-2 rounded border border-slate-600 focus:border-red-500 outline-none" 
                required 
              />
              {error && <div className="text-red-400 text-sm bg-red-900 bg-opacity-30 p-2 rounded">{error}</div>}
              
              <button 
                type="submit" 
                disabled={loading}
                className="w-full bg-red-600 hover:bg-red-700 disabled:bg-slate-600 text-white py-2 rounded font-bold transition"
              >
                {loading ? 'Chargement...' : (isLogin ? 'Connexion' : 'Inscription')}
              </button>
              
              <button 
                type="button" 
                onClick={() => { setIsLogin(!isLogin); setError(''); }} 
                className="w-full text-slate-400 text-sm hover:text-slate-300 transition"
              >
                {isLogin ? 'Pas encore inscrit?' : 'Déjà inscrit?'}
              </button>
            </form>
          </div>
        </div>
      );
    }

    function App({ token, onLogout }) {
      const [section, setSection] = useState('dashboard');
      const [data, setData] = useState({ transactions: [], membres: [], budgets: [] });
      const [user, setUser] = useState(JSON.parse(localStorage.getItem('user') || '{}'));

      useEffect(() => {
        const load = async () => {
          try {
            const trans = await fetch(\`\${API}/api/transactions\`, {
              headers: { 'Authorization': \`Bearer \${token}\` }
            }).then(r => r.json());
            
            const memb = await fetch(\`\${API}/api/members\`, {
              headers: { 'Authorization': \`Bearer \${token}\` }
            }).then(r => r.json());
            
            const budgs = await fetch(\`\${API}/api/budgets\`, {
              headers: { 'Authorization': \`Bearer \${token}\` }
            }).then(r => r.json());
            
            setData({ transactions: trans || [], membres: memb || [], budgets: budgs || [] });
          } catch (err) {
            console.error(err);
          }
        };
        load();
      }, []);

      const totalRec = (data.transactions || []).filter(t => t.type === 'recette').reduce((s, t) => s + t.montant, 0);
      const totalDep = (data.transactions || []).filter(t => t.type === 'depense').reduce((s, t) => s + t.montant, 0);
      const totalMemb = (data.membres || []).length;

      return (
        <div className="min-h-screen bg-gradient-to-br from-slate-900 to-red-900 p-6">
          <div className="max-w-6xl mx-auto">
            <div className="flex justify-between items-center mb-8">
              <div>
                <h1 className="text-4xl font-bold text-white">Gestion Comptable</h1>
                <p className="text-slate-300 text-sm mt-1">Connecté: {user.email}</p>
              </div>
              <button 
                onClick={onLogout} 
                className="bg-red-600 hover:bg-red-700 text-white px-4 py-2 rounded font-semibold transition"
              >
                Déconnexion
              </button>
            </div>

            <div className="flex gap-2 mb-8 flex-wrap">
              {[
                { s: 'dashboard', icon: '📊', label: 'Dashboard' },
                { s: 'comptabilite', icon: '💰', label: 'Comptabilité' },
                { s: 'membres', icon: '👥', label: 'Membres' },
                { s: 'budgets', icon: '📈', label: 'Budgets' }
              ].map(({ s, icon, label }) => (
                <button 
                  key={s}
                  onClick={() => setSection(s)} 
                  className={\`px-4 py-2 rounded font-semibold transition \${
                    section === s 
                      ? 'bg-red-600 text-white' 
                      : 'bg-slate-700 text-slate-300 hover:bg-slate-600'
                  }\`}
                >
                  {icon} {label}
                </button>
              ))}
            </div>

            {section === 'dashboard' && (
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <div className="bg-green-600 rounded-lg p-6 text-white shadow-lg">
                  <p className="text-sm opacity-90">Recettes</p>
                  <p className="text-3xl font-bold mt-2">{totalRec.toFixed(0)}</p>
                  <p className="text-xs mt-1">CHF</p>
                </div>
                <div className="bg-red-600 rounded-lg p-6 text-white shadow-lg">
                  <p className="text-sm opacity-90">Dépenses</p>
                  <p className="text-3xl font-bold mt-2">{totalDep.toFixed(0)}</p>
                  <p className="text-xs mt-1">CHF</p>
                </div>
                <div className="bg-blue-600 rounded-lg p-6 text-white shadow-lg">
                  <p className="text-sm opacity-90">Solde</p>
                  <p className="text-3xl font-bold mt-2">{(totalRec - totalDep).toFixed(0)}</p>
                  <p className="text-xs mt-1">CHF</p>
                </div>
                <div className="bg-purple-600 rounded-lg p-6 text-white shadow-lg">
                  <p className="text-sm opacity-90">Membres</p>
                  <p className="text-3xl font-bold mt-2">{totalMemb}</p>
                  <p className="text-xs mt-1">Actifs</p>
                </div>
              </div>
            )}

            {section === 'comptabilite' && (
              <div className="bg-slate-800 rounded-lg overflow-hidden shadow-lg">
                <table className="w-full text-white">
                  <thead className="bg-slate-700">
                    <tr>
                      <th className="px-4 py-3 text-left">Date</th>
                      <th className="px-4 py-3 text-left">Description</th>
                      <th className="px-4 py-3 text-left">Catégorie</th>
                      <th className="px-4 py-3 text-right">Montant</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(data.transactions || []).map(t => (
                      <tr key={t.id} className="border-b border-slate-700 hover:bg-slate-700">
                        <td className="px-4 py-3">{new Date(t.date).toLocaleDateString('fr-CH')}</td>
                        <td className="px-4 py-3">{t.description}</td>
                        <td className="px-4 py-3"><span className={t.type === 'recette' ? 'text-green-400' : 'text-red-400'}>{t.categorie}</span></td>
                        <td className="px-4 py-3 text-right font-bold">{t.montant.toFixed(2)} CHF</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {section === 'membres' && (
              <div className="bg-slate-800 rounded-lg overflow-hidden shadow-lg">
                <table className="w-full text-white text-sm">
                  <thead className="bg-slate-700">
                    <tr>
                      <th className="px-4 py-3 text-left">Nom</th>
                      <th className="px-4 py-3 text-left">Email</th>
                      <th className="px-4 py-3 text-left">Statut</th>
                      <th className="px-4 py-3 text-right">Cotisation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(data.membres || []).map(m => (
                      <tr key={m.id} className="border-b border-slate-700 hover:bg-slate-700">
                        <td className="px-4 py-3">{m.prenom} {m.nom}</td>
                        <td className="px-4 py-3">{m.email}</td>
                        <td className="px-4 py-3"><span className={m.status === 'actif' ? 'text-green-400' : 'text-yellow-400'}>{m.status}</span></td>
                        <td className="px-4 py-3 text-right">{m.cotisation.toFixed(2)} CHF</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {section === 'budgets' && (
              <div className="bg-slate-800 rounded-lg overflow-hidden shadow-lg">
                <table className="w-full text-white">
                  <thead className="bg-slate-700">
                    <tr>
                      <th className="px-4 py-3 text-left">Nom</th>
                      <th className="px-4 py-3 text-left">Catégorie</th>
                      <th className="px-4 py-3 text-left">Période</th>
                      <th className="px-4 py-3 text-right">Montant</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(data.budgets || []).map(b => (
                      <tr key={b.id} className="border-b border-slate-700 hover:bg-slate-700">
                        <td className="px-4 py-3">{b.nom}</td>
                        <td className="px-4 py-3">{b.categorie}</td>
                        <td className="px-4 py-3">{b.periode}</td>
                        <td className="px-4 py-3 text-right font-bold">{b.montant.toFixed(2)} CHF</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      );
    }

    function Root() {
      const [token, setToken] = useState(localStorage.getItem('token'));
      
      return token 
        ? <App token={token} onLogout={() => { localStorage.clear(); setToken(null); }} /> 
        : <Login onLogin={setToken} />;
    }

    ReactDOM.render(<Root />, document.getElementById('root'));
  </script>
</body>
</html>`);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(\`Server running on port \${PORT}\`);
});
