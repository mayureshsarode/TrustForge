import { useState, type ReactNode } from 'react';
import { Link, Navigate, useLocation } from 'react-router-dom';
import { AlertOctagon, AlertTriangle, CheckCircle2, HelpCircle } from 'lucide-react';
import type { Guidance, Language, LinkQrAnalysis, QrPayloadItem, ScamAnalysis, UrlAnalysisItem } from '../api';
import Shell from '../components/Shell';
import { RISK_STYLE } from '../components/Risk';
import { decodeLabel, fetchLabel, formatAmount, knownScore, mismatchLabel, riskOf } from '../scanResult';
import type { RecentScan } from '../session';

const ICON = { high: AlertOctagon, medium: AlertTriangle, low: CheckCircle2, unknown: HelpCircle };
const LANGUAGES: [Language, string][] = [['en', 'English'], ['hi', 'हिन्दी'], ['mr', 'मराठी']];
const LABELS: Record<string, [string, string]> = {
    'Critical risk': ['अत्यधिक खतरा', 'अत्यंत जास्त धोका'],
    'High risk': ['अधिक खतरा', 'जास्त धोका'],
    'Medium risk': ['मध्यम खतरा', 'मध्यम धोका'],
    'Low risk': ['कम खतरा', 'कमी धोका'],
    'Not verified': ['पुष्टि नहीं हुई', 'पडताळणी झाली नाही'],
};
const TITLES: Record<Language, { act: string; seems: string; why: string; noticed: string; chat: string; qr: string; links: string; phones: string }> = {
    en: { act: 'What to do now', seems: 'This looks like', why: 'Why it looks suspicious', noticed: 'What we noticed', chat: 'How the conversation led you on', qr: 'What the QR code really does', links: 'Links', phones: 'Phone numbers' },
    hi: { act: 'अब क्या करें', seems: 'यह ऐसा लगता है', why: 'यह संदिग्ध क्यों है', noticed: 'हमने क्या देखा', chat: 'बातचीत में आपको कैसे फँसाया गया', qr: 'यह QR कोड असल में क्या करता है', links: 'लिंक', phones: 'फ़ोन नंबर' },
    mr: { act: 'आता काय करावे', seems: 'हे असे वाटते', why: 'हे संशयास्पद का आहे', noticed: 'आम्हाला काय आढळले', chat: 'संभाषणात तुम्हाला कसे अडकवले', qr: 'हा QR कोड प्रत्यक्षात काय करतो', links: 'लिंक', phones: 'फोन नंबर' },
};

function Section({ title, children }: { title: string; children: ReactNode }) {
    return <section className="border-t border-line pt-7"><h2 className="text-xl font-bold">{title}</h2><div className="mt-4">{children}</div></section>;
}

function Facts({ rows }: { rows: [string, ReactNode][] }) {
    return (
        <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-[150px_1fr]">
            {rows.map(([name, value]) => <div key={name} className="contents"><dt className="text-muted">{name}</dt><dd className="mb-2 min-w-0 break-words sm:mb-0">{value}</dd></div>)}
        </dl>
    );
}

function QrDetails({ item }: { item: QrPayloadItem }) {
    const pay = item.payment_intent;
    const reasons = [...(item.claim_mismatch_reasons ?? []), ...(item.qr_risk_reasons ?? [])]
        .map(r => r.replace(/^(\[Message\] )?(CRITICAL MISMATCH: )?/, '')).map(r => r.charAt(0).toUpperCase() + r.slice(1));
    return (
        <div className="rounded-xl border border-line bg-white p-5">
            {pay?.action_summary && <p className="mb-4 text-lg font-semibold">{pay.action_summary}</p>}
            <Facts rows={pay ? [
                ['Pays to', pay.payee_name || 'Name not given'],
                ['UPI ID', pay.vpa || 'Not given'],
                ['Amount', formatAmount(pay.amount, pay.currency, pay.validation?.structure_status !== 'invalid')],
                ['Compared with message', mismatchLabel(item.claim_mismatch_status)],
            ] : [['QR contains', item.raw_payload], ['Compared with message', mismatchLabel(item.claim_mismatch_status)]]} />
            {reasons.length > 0 && <ul className="mt-4 list-disc space-y-1.5 pl-5">{reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>}
            {pay?.validation && <p className="mt-4 text-sm text-muted">{pay.validation.identity_note}</p>}
        </div>
    );
}

function LinkDetails({ item }: { item: UrlAnalysisItem }) {
    return (
        <div className="rounded-xl border border-line bg-white p-5">
            <p className="break-all text-lg font-semibold">{item.original_url}</p>
            {item.target_spoofed && <p className="mt-1 text-high">Imitates {item.target_spoofed}</p>}
            {item.risk_reasons.length > 0
                ? <ul className="mt-3 list-disc space-y-1.5 pl-5">{item.risk_reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
                : <p className="mt-2">No warning signs were found in the address itself.</p>}
            <p className="mt-3 text-sm text-muted">
                {fetchLabel(item.fetch_status)}. {item.domain_age_status === 'known' && item.domain_age_days != null ? `Address registered ${item.domain_age_days} days ago.` : 'Age of the address is unknown.'}
            </p>
        </div>
    );
}

export default function Result() {
    const scan = useLocation().state as RecentScan | null;
    const [lang, setLang] = useState<Language>('en');
    if (!scan?.result) return <Navigate to="/analyse" replace />;

    const r = scan.result;
    const { level, label } = riskOf(r);
    const Icon = ICON[level];
    const scam: ScamAnalysis | null = r.scam_analysis;
    const guide = (r.guidance as Guidance | null)?.[lang];
    const links: LinkQrAnalysis | null = r.link_qr_analysis?.url_analyses ? r.link_qr_analysis : null;
    const payloads = links?.qr_analysis?.payloads ?? [];
    const f = r.features_used ?? {};
    const reasons: string[] = r.incomplete_reasons ?? [];
    const limits = [...(r.model_notice ? [r.model_notice] : []), ...(links?.limitations ?? [])];
    const extraActions: string[] = (links?.safe_actions ?? []).filter(a => !guide?.actions.includes(a)).slice(0, 4);
    const checks: [string, number | null][] = [
        ['Wording', knownScore(f.text_score)], ['Links', knownScore(f.url_risk_score)], ['QR code', knownScore(f.qr_risk_score)],
        ['QR against message', knownScore(f.qr_mismatch_score)], ['Video', knownScore(f.video_score)], ['Voice', knownScore(f.audio_score)],
    ];
    const done = checks.filter(([, v]) => v !== null) as [string, number][];
    const skipped = checks.filter(([, v]) => v === null).map(([n]) => n);
    let summary: string[] = [];
    try {
        const report = typeof r.llm_threat_report === 'string' ? JSON.parse(r.llm_threat_report) : r.llm_threat_report;
        summary = [report?.summary ?? []].flat();
    } catch { /* the sections on this page already explain the result */ }

    return (
        <Shell>
            <div className={RISK_STYLE[level]}>
                <div className="mx-auto max-w-6xl px-4 py-9 sm:px-6">
                    <div className="flex flex-wrap items-start justify-between gap-5">
                        <div className="flex items-start gap-4">
                            <Icon size={44} strokeWidth={2.2} className="mt-1 shrink-0" />
                            <div>
                                <h1 lang={lang} className="text-4xl font-bold">{lang === 'en' ? label : LABELS[label][lang === 'hi' ? 0 : 1]}</h1>
                                <p lang={lang} className="mt-1 text-lg text-ink">{guide?.headline}</p>
                            </div>
                        </div>
                        <div className="flex rounded-lg bg-white p-1 print:hidden" role="group" aria-label="Language of the advice">
                            {LANGUAGES.map(([id, name]) => (
                                <button key={id} type="button" lang={id} aria-pressed={lang === id} onClick={() => setLang(id)} className={`rounded-md px-3 py-1.5 text-sm ${lang === id ? 'bg-forge font-semibold text-white' : 'text-ink'}`}>{name}</button>
                            ))}
                        </div>
                    </div>
                </div>
            </div>

            <div className="mx-auto grid max-w-6xl gap-10 px-4 py-9 sm:px-6 lg:grid-cols-[1fr_300px]">
                <div className="min-w-0 space-y-8">
                    <div className="grid gap-8 md:grid-cols-2" lang={lang}>
                        {!!guide?.types.length && (
                            <section>
                                <h2 className="text-xl font-bold">{TITLES[lang].seems}</h2>
                                <ul className="mt-4 space-y-4">
                                    {guide.types.map(t => <li key={t.id}><span className="block text-lg font-semibold">{t.name}</span><span className="leading-relaxed text-muted">{t.what}</span></li>)}
                                </ul>
                            </section>
                        )}
                        {guide && (
                            <section className={guide.types.length ? '' : 'md:col-span-2'}>
                                <h2 className="text-xl font-bold">{TITLES[lang].act}</h2>
                                <ul className="mt-4 space-y-3 leading-relaxed">
                                    {guide.actions.map(a => <li key={a} className="border-l-4 border-amber pl-3">{a}</li>)}
                                    {lang === 'en' && !guide.types.length && extraActions.map(a => <li key={a} className="border-l-4 border-amber pl-3">{a}</li>)}
                                </ul>
                            </section>
                        )}
                    </div>

                    {reasons.length > 0 && (
                        <Section title={level === 'unknown' ? 'Why there is no clear answer' : 'Not fully checked'}>
                            <ul className="list-disc space-y-1.5 pl-5">{reasons.map(x => <li key={x}>{x}</li>)}</ul>
                        </Section>
                    )}

                    {!!(scam?.signs?.length || scam?.llm_reason) && (
                        <Section title={level === 'low' ? TITLES[lang].noticed : TITLES[lang].why}>
                            <ul className="space-y-5">
                                {scam.signs?.map(s => <li key={s.id}><span className="font-semibold">{s.label}</span><q className="mt-1 block text-muted">{s.quote}</q></li>)}
                            </ul>
                            {scam.llm_reason && <p className="mt-5"><b className="font-semibold">AI review:</b> {scam.llm_reason}</p>}
                        </Section>
                    )}

                    {!!scam?.conversation?.length && (
                        <Section title={TITLES[lang].chat}>
                            <ol className="space-y-5 border-l-2 border-line pl-6">
                                {scam.conversation.map(s => (
                                    <li key={s.stage} className="relative">
                                        <span className="absolute -left-[33px] top-1.5 h-4 w-4 rounded-full border-4 border-paper bg-forge" />
                                        <span className="font-semibold">{s.stage_label}</span> <span className="text-sm text-muted">message {s.turn}, {s.speaker}</span>
                                        <q className="mt-1 block text-muted">{s.quote}</q>
                                    </li>
                                ))}
                            </ol>
                        </Section>
                    )}

                    {payloads.length > 0 && <Section title={TITLES[lang].qr}><div className="space-y-4">{payloads.map((p, i) => <QrDetails key={i} item={p} />)}</div></Section>}
                    {!payloads.length && links?.qr_analysis?.decode_status && decodeLabel(links.qr_analysis.decode_status) && r.input_type === 'qr' && (
                        <Section title="QR code"><p>{decodeLabel(links.qr_analysis.decode_status)}</p></Section>
                    )}
                    {!!links?.url_analyses.length && <Section title={TITLES[lang].links}><div className="space-y-4">{links.url_analyses.map((u, i) => <LinkDetails key={i} item={u} />)}</div></Section>}

                    {!!scam?.phone_numbers?.length && (
                        <Section title={TITLES[lang].phones}>
                            <Facts rows={scam.phone_numbers.map(p => [p.number, p.status === 'official' ? `Listed by ${p.organisation}` : 'Not verified. Find the number on the official website instead.'])} />
                        </Section>
                    )}
                </div>

                <aside className="space-y-8">
                    <div className="flex flex-col gap-3 print:hidden">
                        <Link to={`/analyse?type=${r.input_type ?? 'message'}`} className="rounded-lg bg-forge px-5 py-3 text-center font-semibold text-white hover:bg-forge-dark">Check something else</Link>
                        <button type="button" onClick={() => window.print()} className="rounded-lg border border-forge px-5 py-3 font-semibold text-forge hover:bg-forge-soft">Save as PDF</button>
                    </div>
                    {scan.preview && (
                        <div>
                            <h2 className="font-semibold">What you sent</h2>
                            <p className="mt-2 max-h-56 overflow-y-auto whitespace-pre-line break-words rounded-xl border border-line bg-white p-4 text-[15px]">{scan.preview}</p>
                        </div>
                    )}
                    <div>
                        <h2 className="font-semibold">Checks completed</h2>
                        {r.threat_probability != null && <p className="mt-1 text-muted">Overall risk score: <b className="text-ink">{Math.round(r.threat_probability)} of 100</b></p>}
                        <ul className="mt-3 space-y-3">
                            {done.map(([name, value]) => (
                                <li key={name}>
                                    <span className="flex justify-between text-[15px]"><span>{name}</span><span>{Math.round(value * 100)}</span></span>
                                    <span className="mt-1 block h-1.5 rounded bg-line"><span className={`block h-full rounded ${value >= 0.55 ? 'bg-high' : value >= 0.25 ? 'bg-amber' : 'bg-low'}`} style={{ width: `${Math.max(2, value * 100)}%` }} /></span>
                                </li>
                            ))}
                        </ul>
                        {skipped.length > 0 && <p className="mt-3 text-sm text-muted">Not checked or not needed: {skipped.join(', ')}.</p>}
                        <p className="mt-3 text-sm text-muted">{f.is_auth ? 'The sender is verified by a registered signature.' : 'The sender is not verified by a registered signature.'}</p>
                        {r.authentication_conflict && <p className="mt-3 text-sm text-medium">{r.authentication_conflict}</p>}
                    </div>
                    {(limits.length > 0 || summary.length > 0) && (
                        <details className="text-sm">
                            <summary className="cursor-pointer font-semibold">Limits and full summary</summary>
                            <ul className="mt-3 list-disc space-y-1.5 pl-5 text-muted">{limits.map(x => <li key={x}>{x}</li>)}</ul>
                            {summary.map((x, i) => <p key={i} className="mt-3 text-muted">{x}</p>)}
                        </details>
                    )}
                </aside>
            </div>
        </Shell>
    );
}
