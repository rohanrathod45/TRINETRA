import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { TrendingUp } from 'lucide-react';
import { EmptyState } from '../common/StatusStates.jsx';

const ThreatTrendsChart = ({ trends = { days: 7, series: [] }, onDaysChange }) => {
  const series = trends.series || [];
  const hasActivity = series.some(
    (point) => (point.threats || 0) + (point.events || 0) + (point.alerts || 0) > 0
  );

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">Threat &amp; Intelligence Trends</h3>
          <p className="text-[11px] text-slate-400">
            Daily activity over the last {trends.days || 7} days (UTC)
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-[11px]">
          {[7, 14].map((d) => (
            <button
              key={d}
              type="button"
              onClick={() => onDaysChange?.(d)}
              className={`rounded-md px-2.5 py-1 font-medium transition cursor-pointer ${
                trends.days === d ? 'bg-cyan-500/15 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {d}D
            </button>
          ))}
        </div>
      </div>

      {!hasActivity ? (
        <EmptyState
          icon={TrendingUp}
          title={`No activity recorded in the last ${trends.days || 7} days`}
          description="Daily counts for Threats, Intelligence Events, and Alerts will appear here as data arrives."
        />
      ) : (
        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={series} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
              <defs>
                <linearGradient id="threatsGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#22d3ee" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="eventsGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#34d399" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#34d399" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="alertsGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#fb7185" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#fb7185" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="label" stroke="#94a3b8" fontSize={11} />
              <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={11} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0f172a',
                  borderColor: '#334155',
                  borderRadius: '0.5rem',
                  fontSize: '12px',
                  color: '#f1f5f9',
                }}
              />
              <Legend wrapperStyle={{ fontSize: '11px' }} />
              <Area
                type="monotone"
                dataKey="threats"
                name="Threats"
                stroke="#22d3ee"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#threatsGrad)"
              />
              <Area
                type="monotone"
                dataKey="events"
                name="Intel Events"
                stroke="#34d399"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#eventsGrad)"
              />
              <Area
                type="monotone"
                dataKey="alerts"
                name="Alerts"
                stroke="#fb7185"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#alertsGrad)"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </section>
  );
};

export default ThreatTrendsChart;
