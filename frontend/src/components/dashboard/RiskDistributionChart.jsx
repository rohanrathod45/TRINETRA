import { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BarChart3 } from 'lucide-react';
import { EmptyState } from '../common/StatusStates.jsx';

const BAR_COLORS = {
  LOW: '#10b981',
  MEDIUM: '#f59e0b',
  HIGH: '#f97316',
  CRITICAL: '#f43f5e',
};

const RiskDistributionChart = ({ riskDistribution = {}, threatSeverityDistribution = {} }) => {
  const [view, setView] = useState('threats');

  const data =
    view === 'predictions'
      ? [
          { level: 'LOW', count: riskDistribution.LOW ?? 0 },
          { level: 'MEDIUM', count: riskDistribution.MEDIUM ?? 0 },
          { level: 'HIGH', count: riskDistribution.HIGH ?? 0 },
          { level: 'CRITICAL', count: riskDistribution.CRITICAL ?? 0 },
        ]
      : [
          { level: 'LOW', count: threatSeverityDistribution.low ?? 0 },
          { level: 'MEDIUM', count: threatSeverityDistribution.medium ?? 0 },
          { level: 'HIGH', count: threatSeverityDistribution.high ?? 0 },
          { level: 'CRITICAL', count: threatSeverityDistribution.critical ?? 0 },
        ];

  const totalCount = data.reduce((sum, item) => sum + item.count, 0);

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">Risk &amp; Severity Distribution</h3>
          <p className="text-[11px] text-slate-400">
            Breakdown aggregated from live MongoDB collections
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-[11px]">
          <button
            type="button"
            onClick={() => setView('threats')}
            className={`rounded-md px-2.5 py-1 font-medium transition cursor-pointer ${
              view === 'threats' ? 'bg-cyan-500/15 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Threats
          </button>
          <button
            type="button"
            onClick={() => setView('predictions')}
            className={`rounded-md px-2.5 py-1 font-medium transition cursor-pointer ${
              view === 'predictions' ? 'bg-cyan-500/15 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Predictions
          </button>
        </div>
      </div>

      {totalCount === 0 ? (
        <EmptyState
          icon={BarChart3}
          title="No distribution data yet"
          description="Ingest threats, load Demo Sample Data, or run predictions to populate this distribution chart."
        />
      ) : (
        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="level" stroke="#94a3b8" fontSize={11} />
              <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={11} />
              <Tooltip
                cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                contentStyle={{
                  backgroundColor: '#0f172a',
                  borderColor: '#334155',
                  borderRadius: '0.5rem',
                  fontSize: '12px',
                  color: '#f1f5f9',
                }}
              />
              <Bar dataKey="count" name="Records" radius={[6, 6, 0, 0]}>
                {data.map((entry) => (
                  <Cell key={entry.level} fill={BAR_COLORS[entry.level] || '#22d3ee'} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </section>
  );
};

export default RiskDistributionChart;
