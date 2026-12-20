import { AlertCircle, Database, Inbox, Loader2, Sparkles } from 'lucide-react';

export function StatCard({ title, value, subtitle, icon: Icon, accent = 'orchid', badge }) {
  const accentMap = {
    coral: {
      bg: 'from-[#FF8066]/20 to-[#FFD36E]/10',
      iconBg: 'bg-[#FF8066]/15 text-[#E85A3F]',
      ring: 'border-[#FF8066]/25',
    },
    lagoon: {
      bg: 'from-[#32CDB5]/20 to-[#A8E6CF]/15',
      iconBg: 'bg-[#32CDB5]/15 text-[#1CA590]',
      ring: 'border-[#32CDB5]/25',
    },
    orchid: {
      bg: 'from-[#9275F5]/20 to-[#FF8066]/10',
      iconBg: 'bg-[#9275F5]/15 text-[#6E4EE0]',
      ring: 'border-[#9275F5]/25',
    },
    mango: {
      bg: 'from-[#FFD36E]/30 to-[#FF8066]/10',
      iconBg: 'bg-[#FFD36E]/25 text-[#B57B0E]',
      ring: 'border-[#FFD36E]/35',
    },
    jade: {
      bg: 'from-[#A8E6CF]/35 to-[#32CDB5]/10',
      iconBg: 'bg-[#A8E6CF]/35 text-[#257A5B]',
      ring: 'border-[#A8E6CF]/45',
    },
  };
  const style = accentMap[accent] || accentMap.orchid;

  return (
    <div className={`aurora-card p-5 relative overflow-hidden border ${style.ring}`}>
      <div className={`pointer-events-none absolute -right-6 -top-6 h-24 w-24 rounded-full bg-gradient-to-br ${style.bg} blur-xl`} />
      <div className="flex items-start justify-between gap-3 relative">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-ink-muted dark:text-[#b9abc9]">
            {title}
          </p>
          <p className="mt-2 text-2xl sm:text-3xl font-extrabold tracking-tight text-ink dark:text-[#f9f2ec]">
            {value}
          </p>
          {subtitle && (
            <p className="mt-1.5 text-xs text-ink-muted dark:text-[#b9abc9] flex items-center gap-1.5">
              {badge && (
                <span className="inline-flex items-center px-1.5 py-0.5 rounded-md bg-white/70 dark:bg-white/10 font-semibold text-[11px]">
                  {badge}
                </span>
              )}
              <span>{subtitle}</span>
            </p>
          )}
        </div>
        {Icon && (
          <div className={`h-11 w-11 rounded-2xl flex items-center justify-center shrink-0 ${style.iconBg}`}>
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>
    </div>
  );
}

export function StatusBadge({ value }) {
  const key = String(value || '').toLowerCase();
  const styles = {
    critical: 'bg-[#FFE6E0] text-[#D14228] border-[#FF8066]/40 dark:bg-[#FF8066]/20 dark:text-[#FF9D8A]',
    high: 'bg-[#FFF0E0] text-[#C25A12] border-[#FF9E5E]/40 dark:bg-[#FF9E5E]/20 dark:text-[#FFB884]',
    medium: 'bg-[#FFF5DA] text-[#A4720C] border-[#FFD36E]/55 dark:bg-[#FFD36E]/20 dark:text-[#FFE099]',
    low: 'bg-[#E6F9F2] text-[#267A5B] border-[#A8E6CF]/60 dark:bg-[#A8E6CF]/20 dark:text-[#A8E6CF]',
    malicious: 'bg-[#FFE6E0] text-[#D14228] border-[#FF8066]/40 dark:bg-[#FF8066]/20 dark:text-[#FF9D8A]',
    normal: 'bg-[#DFF8F3] text-[#178271] border-[#32CDB5]/40 dark:bg-[#32CDB5]/20 dark:text-[#74E5D2]',
    benign: 'bg-[#DFF8F3] text-[#178271] border-[#32CDB5]/40 dark:bg-[#32CDB5]/20 dark:text-[#74E5D2]',
    online: 'bg-[#DFF8F3] text-[#178271] border-[#32CDB5]/40 dark:bg-[#32CDB5]/20 dark:text-[#74E5D2]',
    active: 'bg-[#DFF8F3] text-[#178271] border-[#32CDB5]/40 dark:bg-[#32CDB5]/20 dark:text-[#74E5D2]',
    warning: 'bg-[#FFF5DA] text-[#A4720C] border-[#FFD36E]/55 dark:bg-[#FFD36E]/20 dark:text-[#FFE099]',
    congested: 'bg-[#FFF5DA] text-[#A4720C] border-[#FFD36E]/55 dark:bg-[#FFD36E]/20 dark:text-[#FFE099]',
    monitoring: 'bg-[#EEE9FE] text-[#5F41D1] border-[#9275F5]/40 dark:bg-[#9275F5]/20 dark:text-[#C5B5FF]',
    acknowledged: 'bg-[#EEE9FE] text-[#5F41D1] border-[#9275F5]/40 dark:bg-[#9275F5]/20 dark:text-[#C5B5FF]',
    mitigated: 'bg-[#E6F9F2] text-[#267A5B] border-[#A8E6CF]/60 dark:bg-[#A8E6CF]/20 dark:text-[#A8E6CF]',
    resolved: 'bg-[#E6F9F2] text-[#267A5B] border-[#A8E6CF]/60 dark:bg-[#A8E6CF]/20 dark:text-[#A8E6CF]',
    blocked: 'bg-[#FFE6E0] text-[#D14228] border-[#FF8066]/40 dark:bg-[#FF8066]/20 dark:text-[#FF9D8A]',
    quarantined: 'bg-[#FFE6E0] text-[#D14228] border-[#FF8066]/40 dark:bg-[#FF8066]/20 dark:text-[#FF9D8A]',
    offline: 'bg-slate-200 text-slate-700 border-slate-300 dark:bg-white/10 dark:text-slate-300',
    open: 'bg-[#FFE6E0] text-[#D14228] border-[#FF8066]/40 dark:bg-[#FF8066]/20 dark:text-[#FF9D8A]',
    new: 'bg-[#FFE6E0] text-[#D14228] border-[#FF8066]/40 dark:bg-[#FF8066]/20 dark:text-[#FF9D8A]',
    investigating: 'bg-[#EEE9FE] text-[#5F41D1] border-[#9275F5]/40 dark:bg-[#9275F5]/20 dark:text-[#C5B5FF]',
    false_positive: 'bg-slate-200/80 text-slate-700 border-slate-300 dark:bg-white/10 dark:text-slate-300',
    generated: 'bg-[#FFF5DA] text-[#A4720C] border-[#FFD36E]/55 dark:bg-[#FFD36E]/20 dark:text-[#FFE099]',
    manually_applied: 'bg-[#EEE9FE] text-[#5F41D1] border-[#9275F5]/40 dark:bg-[#9275F5]/20 dark:text-[#C5B5FF]',
    verified: 'bg-[#DFF8F3] text-[#178271] border-[#32CDB5]/40 dark:bg-[#32CDB5]/20 dark:text-[#74E5D2]',
    rolled_back: 'bg-slate-200/80 text-slate-700 border-slate-300 dark:bg-white/10 dark:text-slate-300',
    paused: 'bg-[#FFF5DA] text-[#A4720C] border-[#FFD36E]/55 dark:bg-[#FFD36E]/20 dark:text-[#FFE099]',
    drop: 'bg-[#FFE6E0] text-[#D14228] border-[#FF8066]/40 dark:bg-[#FF8066]/20 dark:text-[#FF9D8A]',
    rate_limit: 'bg-[#FFF5DA] text-[#A4720C] border-[#FFD36E]/55 dark:bg-[#FFD36E]/20 dark:text-[#FFE099]',
    quarantine: 'bg-[#EEE9FE] text-[#5F41D1] border-[#9275F5]/40 dark:bg-[#9275F5]/20 dark:text-[#C5B5FF]',
    redirect: 'bg-[#DFF8F3] text-[#178271] border-[#32CDB5]/40 dark:bg-[#32CDB5]/20 dark:text-[#74E5D2]',
  };
  const cls =
    styles[key] ||
    'bg-[#EEE9FE] text-[#5F41D1] border-[#9275F5]/30 dark:bg-[#9275F5]/20 dark:text-[#C5B5FF]';

  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold border capitalize whitespace-nowrap ${cls}`}>
      {String(value || 'unknown').replace('_', ' ')}
    </span>
  );
}

export function SectionHeader({ title, description, actions, badge }) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-6">
      <div>
        <div className="flex items-center gap-2.5 flex-wrap">
          <h1 className="text-2xl font-extrabold tracking-tight text-ink dark:text-[#f9f2ec]">
            {title}
          </h1>
          {badge && (
            <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-[#EEE9FE] text-[#6E4EE0] dark:bg-[#9275F5]/25 dark:text-[#CBBFFF]">
              <Sparkles className="h-3 w-3" />
              {badge}
            </span>
          )}
        </div>
        {description && (
          <p className="mt-1 text-sm text-ink-muted dark:text-[#c0b4d1]">{description}</p>
        )}
      </div>
      {actions && <div className="flex items-center gap-2.5 flex-wrap">{actions}</div>}
    </div>
  );
}

export function DemoBanner({ message, dbEngine }) {
  return (
    <div className="mb-5 rounded-2xl border border-[#FFD36E]/60 bg-gradient-to-r from-[#FFF5DA]/90 via-[#FFF9F2]/90 to-[#DFF8F3]/75 dark:from-[#FFD36E]/15 dark:via-[#251d36]/80 dark:to-[#32CDB5]/10 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
      <div className="flex items-center gap-2 text-[#7C570A] dark:text-[#FFE099] font-medium">
        <Database className="h-4 w-4 shrink-0" />
        <span>{message || 'Showing clearly labelled SDN demo telemetry stored in the database.'}</span>
      </div>
      {dbEngine && (
        <span className="px-2 py-0.5 rounded-full bg-white/80 dark:bg-white/10 font-mono text-[11px] font-semibold text-ink dark:text-[#f9f2ec]">
          DB: {dbEngine === 'postgresql' ? 'PostgreSQL' : dbEngine === 'sqlite_fallback' ? 'SQLite (Local Demo Fallback)' : dbEngine}
        </span>
      )}
    </div>
  );
}

export function LoadingState({ label = 'Loading telemetry...' }) {
  return (
    <div className="aurora-card p-12 flex flex-col items-center justify-center text-center gap-3">
      <Loader2 className="h-8 w-8 text-orchid animate-spin" />
      <p className="text-sm font-medium text-ink-muted dark:text-[#c0b4d1]">{label}</p>
    </div>
  );
}

export function ErrorState({ message, onRetry }) {
  return (
    <div className="aurora-card p-8 border-[#FF8066]/40 flex flex-col items-center justify-center text-center gap-3">
      <div className="h-12 w-12 rounded-2xl bg-[#FFE6E0] text-[#D14228] flex items-center justify-center">
        <AlertCircle className="h-6 w-6" />
      </div>
      <p className="text-sm font-semibold text-ink dark:text-[#f9f2ec]">Unable to load data</p>
      <p className="text-xs text-ink-muted dark:text-[#c0b4d1] max-w-md">{message}</p>
      {onRetry && (
        <button onClick={onRetry} className="aurora-btn-ghost text-xs mt-1">
          Try Again
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title = 'No records found', message = 'Try adjusting your filters or create a new entry.', action }) {
  return (
    <div className="aurora-card p-10 flex flex-col items-center justify-center text-center gap-2.5">
      <div className="h-12 w-12 rounded-2xl bg-[#EEE9FE] text-[#6E4EE0] flex items-center justify-center">
        <Inbox className="h-6 w-6" />
      </div>
      <p className="text-sm font-bold text-ink dark:text-[#f9f2ec]">{title}</p>
      <p className="text-xs text-ink-muted dark:text-[#c0b4d1] max-w-sm">{message}</p>
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}
