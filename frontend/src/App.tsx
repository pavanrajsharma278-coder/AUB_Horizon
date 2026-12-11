import React, { useState } from 'react';
import { Building2, FileText, GraduationCap, KeyRound, Settings2, ShieldCheck } from 'lucide-react';
import { StudentPortal } from './portals/StudentPortal.tsx';
import { ConductorPortal } from './portals/ConductorPortal.tsx';
import { TrusteePortal } from './portals/TrusteePortal.tsx';
import { AdminPortal } from './portals/AdminPortal.tsx';
import { SetterPortal } from './portals/SetterPortal.tsx';

type PortalKey = 'home' | 'student' | 'conductor' | 'trustee' | 'admin' | 'setter';

export function App() {
  const [portal, setPortal] = useState<PortalKey>('home');

  if (portal === 'student') return <StudentPortal onBack={() => setPortal('home')} />;
  if (portal === 'conductor') return <ConductorPortal onBack={() => setPortal('home')} />;
  if (portal === 'trustee') return <TrusteePortal onBack={() => setPortal('home')} />;
  if (portal === 'admin') return <AdminPortal onBack={() => setPortal('home')} />;
  if (portal === 'setter') return <SetterPortal onBack={() => setPortal('home')} />;

  const portals = [
    {
      key: 'student' as const,
      title: 'Student Portal',
      description: 'SMS OTP identity verification, examination countdown, and authorized watermarked paper access.',
      icon: GraduationCap,
      badge: 'SMS OTP + Ed25519 Token',
    },
    {
      key: 'conductor' as const,
      title: 'Conductor / Invigilator Portal',
      description: 'Centre-isolated attendance verification, schedule tracking, and incident reporting.',
      icon: Building2,
      badge: 'Metadata Only · Zero Paper Access',
    },
    {
      key: 'trustee' as const,
      title: 'Independent Trustee Portal',
      description: '3-of-5 threshold release authorization with SHA-256 integrity verification and immutable voting.',
      icon: KeyRound,
      badge: 'TOTP MFA + 3-of-5 Quorum',
    },
    {
      key: 'setter' as const,
      title: 'Question Setter Portal',
      description: 'Independent question-bank submissions (max 75/setter across 10 topics, cannot self-approve).',
      icon: FileText,
      badge: '45 Independent Setters',
    },
    {
      key: 'admin' as const,
      title: 'Administrator Console',
      description: 'Examination scheduling, centre governance, security policies, and tamper-evident audit logs.',
      icon: Settings2,
      badge: 'Separated From Paper Plaintext',
    },
  ];

  return (
    <div className="min-h-screen bg-stone-50 text-stone-900">
      <div className="mx-auto max-w-4xl px-4 py-16 sm:px-6">
        <div className="mb-12 space-y-3">
          <div className="inline-flex items-center gap-2 rounded-full border border-stone-200 bg-white px-3 py-1 text-xs font-medium text-stone-700">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-700" />
            Controlled Question Paper Release Architecture
          </div>
          <h1 className="text-3xl font-semibold tracking-tight text-stone-900">
            AegisExam Security Platform
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-stone-600">
            Select your role-isolated authentication portal. Question papers remain envelope-encrypted with
            AES-256-GCM until a 3-of-5 independent trustee quorum authorizes release and candidate identity is
            verified via SMS OTP.
          </p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          {portals.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => setPortal(item.key)}
                className="group flex flex-col justify-between rounded-2xl border border-stone-200 bg-white p-6 text-left transition-colors hover:border-stone-400"
              >
                <div>
                  <div className="mb-4 flex items-center justify-between">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-stone-200 bg-stone-50 text-stone-800">
                      <Icon className="h-4.5 w-4.5" />
                    </div>
                    <span className="rounded-md border border-stone-200 bg-stone-50 px-2 py-0.5 text-[11px] font-medium text-stone-600">
                      {item.badge}
                    </span>
                  </div>
                  <h2 className="text-base font-semibold text-stone-900">{item.title}</h2>
                  <p className="mt-1.5 text-xs leading-relaxed text-stone-600">{item.description}</p>
                </div>
                <div className="mt-5 text-xs font-medium text-stone-900 group-hover:underline">
                  Open portal →
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
export default App;
