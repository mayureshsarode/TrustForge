import { riskOf, type RiskLevel } from '../scanResult';

export const RISK_STYLE: Record<RiskLevel, string> = {
    high: 'bg-high-soft text-high', medium: 'bg-medium-soft text-medium', low: 'bg-low-soft text-low', unknown: 'bg-unknown-soft text-unknown',
};

export function RiskTag({ scan }: { scan: any }) {
    const { level, label } = riskOf(scan);
    return <span className={`inline-block rounded-md px-2.5 py-1 text-sm font-semibold ${RISK_STYLE[level]}`}>{label}</span>;
}
