import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api';
import Shell from '../components/Shell';
import { RiskTag } from '../components/Risk';
import { fromHistory } from '../scanResult';
import { recentScans, signedIn, type RecentScan } from '../session';

const KINDS: Record<string, string> = { message: 'Message or link', qr: 'QR or payment', conversation: 'Conversation', media: 'Video or audio' };

export default function History() {
    const navigate = useNavigate();
    const [scans, setScans] = useState<RecentScan[]>(signedIn() ? [] : recentScans());

    useEffect(() => {
        if (!signedIn()) return;
        api.getScanHistory().then((rows: any[]) => setScans(rows.map(row => ({
            id: row.id, time: row.timestamp?.endsWith('Z') ? row.timestamp : `${row.timestamp}Z`, preview: row.raw_context_text?.trim() || '', result: fromHistory(row),
        }))));
    }, []);

    return (
        <Shell>
            <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
                <h1 className="text-3xl font-bold sm:text-4xl">Your past checks</h1>
                {!signedIn() && (
                    <p className="mt-3 text-muted">These are kept only until you close this tab. <Link to="/login" className="font-semibold text-forge underline">Sign in</Link> to save them.</p>
                )}
                {scans.length === 0 ? (
                    <p className="mt-10">Nothing here yet. <Link to="/analyse" className="font-semibold text-forge underline">Check a message</Link> to get started.</p>
                ) : (
                    <ul className="mt-8 divide-y divide-line border-y border-line">
                        {scans.map(scan => (
                            <li key={scan.id}>
                                <button type="button" onClick={() => navigate('/result', { state: scan })} className="grid w-full gap-x-6 gap-y-2 py-5 text-left hover:bg-white sm:grid-cols-[140px_1fr_170px] sm:items-center sm:px-3">
                                    <span><RiskTag scan={scan.result} /></span>
                                    <span className="min-w-0">
                                        <span className="block font-semibold">{scan.result.scam_analysis?.types?.[0]?.label ?? 'No scam type found'}</span>
                                        <span className="line-clamp-1 text-muted">{scan.preview || 'File only'}</span>
                                    </span>
                                    <span className="text-sm text-muted">
                                        {KINDS[scan.result.input_type] ?? 'Check'}<br />
                                        {new Date(scan.time).toLocaleString('en-IN', { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })}
                                    </span>
                                </button>
                            </li>
                        ))}
                    </ul>
                )}
            </div>
        </Shell>
    );
}
