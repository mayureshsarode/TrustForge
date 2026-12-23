import { useEffect, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Upload, X } from 'lucide-react';
import { api } from '../api';
import Shell from '../components/Shell';
import { rememberScan } from '../session';

interface Example { label: string; text: string; file?: string }
interface Tab {
    id: string; name: string; intro: string; textLabel: string; placeholder: string; rows: number;
    file?: { label: string; accept: string; hint: string; required?: boolean }; checks: string[]; examples: Example[];
}

const TABS: Tab[] = [
    {
        id: 'message', name: 'Message or link', intro: 'Paste the whole message, including any link or phone number in it.',
        textLabel: 'Message or web address', placeholder: 'Paste an SMS, WhatsApp message, email or link', rows: 7,
        file: { label: 'Or add a document', accept: '.pdf,.eml,.txt', hint: 'PDF, email (.eml) or text file' },
        checks: ['Scam wording and pressure tactics', 'Web addresses that imitate real ones', 'Phone numbers', 'Whether an organisation signed it'],
        examples: [
            { label: 'Fake KYC', text: 'Dear customer, your SBI account will be blocked today. Update your KYC immediately at http://sbi-kyc-update.xyz or call 9876501234.' },
            { label: 'Investment (Hindi)', text: 'हमारे टेलीग्राम ग्रुप से जुड़ें और हर महीने 40% गारंटीड रिटर्न पाएं।' },
            { label: 'Genuine bank alert', text: 'Your OTP for the transaction of Rs 2,500 at Amazon is 482913. Do not share it with anyone. The bank never asks for your OTP.' },
        ],
    },
    {
        id: 'qr', name: 'QR or payment', intro: 'Add the QR image, and tell us what you were told about it. Comparing the two is how refund scams are caught.',
        textLabel: 'What did the message say?', placeholder: 'For example: Scan this QR to get your refund', rows: 4,
        file: { label: 'QR image or screenshot', accept: 'image/png,image/jpeg,image/webp', hint: 'PNG, JPG or WEBP', required: true },
        checks: ['Where the money would go, and how much', 'Whether that matches the message', 'Links hidden inside the QR'],
        examples: [
            { label: 'Refund QR', text: 'Scan this QR code to receive your refund of Rs 5000', file: 'refund-qr.png' },
            { label: 'Refund QR (Marathi)', text: 'परतावा मिळवण्यासाठी हा QR स्कॅन करा', file: 'refund-qr.png' },
            { label: 'Link QR', text: 'Scan to update your account details', file: 'link-qr.png' },
        ],
    },
    {
        id: 'conversation', name: 'Conversation', intro: 'Paste a chat or call transcript. Put each message on a new line, starting with who said it.',
        textLabel: 'Chat or call transcript', placeholder: 'Caller: I am calling from your bank\nMe: Yes?\nCaller: Your card will be blocked today', rows: 10,
        checks: ['Each step the other person takes', 'Requests for OTPs, apps or money', 'How the pressure builds up'],
        examples: [{
            label: 'Fake bank call',
            text: 'Caller: Hello, I am calling from HDFC Bank customer care.\nMe: Yes, tell me.\nCaller: Your KYC has expired and your account will be blocked today.\nMe: What should I do?\nCaller: Please install the AnyDesk app so I can help you.\nMe: Okay, done.\nCaller: Now tell me the OTP you received.',
        }],
    },
    {
        id: 'media', name: 'Video or audio', intro: 'Add a video, voice note or call recording. Longer files take more time.',
        textLabel: 'Message that came with it (optional)', placeholder: 'Anything the sender wrote', rows: 3,
        file: { label: 'Video or audio file', accept: 'video/*,audio/*', hint: 'MP4, MP3, WAV and similar', required: true },
        checks: ['Signs of a cloned voice', 'Signs of an edited video', 'Scam wording that is spoken or shown'],
        examples: [],
    },
];

export default function Analyse() {
    const navigate = useNavigate();
    const [params, setParams] = useSearchParams();
    const tab = TABS.find(t => t.id === params.get('type')) ?? TABS[0];
    const [text, setText] = useState('');
    const [file, setFile] = useState<File | null>(null);
    const [preview, setPreview] = useState('');
    const [seconds, setSeconds] = useState<number | null>(null);
    const [error, setError] = useState('');
    const picker = useRef<HTMLInputElement>(null);
    const busy = seconds !== null;

    useEffect(() => {
        if (!file?.type.startsWith('image/')) return setPreview('');
        const url = URL.createObjectURL(file);
        setPreview(url);
        return () => URL.revokeObjectURL(url);
    }, [file]);

    useEffect(() => {
        if (!busy) return;
        const timer = setInterval(() => setSeconds(s => (s === null ? null : s + 1)), 1000);
        return () => clearInterval(timer);
    }, [busy]);

    const choose = (id: string) => { setParams({ type: id }, { replace: true }); setText(''); setFile(null); setError(''); };

    const useExample = async (example: Example) => {
        setError('');
        setText(example.text);
        setFile(null);
        if (example.file) {
            const blob = await (await fetch(`/samples/${example.file}`)).blob();
            setFile(new File([blob], example.file, { type: 'image/png' }));
        }
    };

    const submit = async () => {
        if (tab.file?.required && !file) return setError(`Add the ${tab.file.label.toLowerCase()} first.`);
        if (!text.trim() && !file) return setError('Paste something to check first.');
        setError('');
        setSeconds(0);
        try {
            const result = await api.analyzeUnified({ text: text.trim() || undefined, file: file ?? undefined, inputType: tab.id });
            const scan = { id: result.scan_id, time: new Date().toISOString(), preview: text.trim() || file?.name || '', result };
            rememberScan(scan);
            navigate('/result', { state: scan });
        } catch {
            setError('The check could not be completed. Make sure the TrustForge services are running, then try again.');
            setSeconds(null);
        }
    };

    return (
        <Shell>
            <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
                <h1 className="text-3xl font-bold sm:text-4xl">What would you like to check?</h1>
                <div role="tablist" aria-label="Type of check" className="mt-6 flex gap-1 overflow-x-auto border-b border-line">
                    {TABS.map(t => (
                        <button key={t.id} type="button" role="tab" id={`tab-${t.id}`} aria-selected={t === tab} aria-controls="panel" disabled={busy} onClick={() => choose(t.id)}
                            className={`whitespace-nowrap border-b-[3px] px-4 py-3 ${t === tab ? 'border-forge font-semibold text-forge' : 'border-transparent text-muted hover:text-ink'}`}>
                            {t.name}
                        </button>
                    ))}
                </div>

                <div id="panel" role="tabpanel" aria-labelledby={`tab-${tab.id}`} className="mt-8 grid gap-10 lg:grid-cols-[1fr_280px]">
                    <form onSubmit={e => { e.preventDefault(); submit(); }}>
                        <p className="max-w-2xl text-[17px] text-muted">{tab.intro}</p>
                        <div className={`mt-6 flex gap-6 ${tab.file?.required ? 'flex-col-reverse' : 'flex-col'}`}>
                            <div>
                                <label htmlFor="text" className="font-semibold">{tab.textLabel}</label>
                                <textarea id="text" value={text} onChange={e => setText(e.target.value)} disabled={busy} rows={tab.rows} maxLength={20000} placeholder={tab.placeholder}
                                    className="mt-2 w-full rounded-xl border border-line bg-white p-4 text-[17px] leading-relaxed placeholder:text-muted/80" />
                            </div>
                            {tab.file && (
                                <div>
                                    <span className="font-semibold">{tab.file.label}</span>
                                    <input ref={picker} type="file" accept={tab.file.accept} className="sr-only" tabIndex={-1} aria-hidden
                                        onChange={e => { setFile(e.target.files?.[0] ?? null); setError(''); e.target.value = ''; }} />
                                    {file ? (
                                        <div className="mt-2 flex items-center gap-4 rounded-xl border border-line bg-white p-4">
                                            {preview && <img src={preview} alt="Chosen file" className="h-24 w-24 rounded object-contain" />}
                                            <span className="min-w-0 flex-1 break-words">{file.name}</span>
                                            <button type="button" disabled={busy} onClick={() => setFile(null)} aria-label="Remove file" className="rounded p-2 text-muted hover:text-ink"><X size={20} /></button>
                                        </div>
                                    ) : (
                                        <button type="button" disabled={busy} onClick={() => picker.current?.click()}
                                            onDragOver={e => e.preventDefault()} onDrop={e => { e.preventDefault(); setFile(e.dataTransfer.files?.[0] ?? null); }}
                                            className="mt-2 flex w-full items-center gap-3 rounded-xl border-2 border-dashed border-line bg-white px-4 py-5 text-left hover:border-forge">
                                            <Upload size={22} className="text-forge" />
                                            <span>Choose a file or drop it here <span className="block text-sm text-muted">{tab.file.hint}</span></span>
                                        </button>
                                    )}
                                </div>
                            )}
                        </div>

                        {error && <p role="alert" className="mt-5 rounded-lg bg-high-soft px-4 py-3 text-high">{error}</p>}
                        <div className="mt-6 flex flex-wrap items-center gap-4">
                            <button type="submit" disabled={busy} className="rounded-lg bg-forge px-8 py-3.5 font-semibold text-white hover:bg-forge-dark disabled:opacity-60">
                                {busy ? 'Checking…' : 'Check now'}
                            </button>
                            {busy && (
                                <p role="status" className="text-muted">
                                    {seconds! < 6 ? 'Reading what you sent.' : `Still working (${seconds} seconds). The first Hindi or Marathi check, and any video, can take longer.`}
                                </p>
                            )}
                        </div>
                    </form>

                    <aside className="space-y-8">
                        {tab.examples.length > 0 && (
                            <div>
                                <h2 className="font-semibold">Try an example</h2>
                                <div className="mt-3 flex flex-wrap gap-2 lg:flex-col lg:items-start">
                                    {tab.examples.map(e => (
                                        <button key={e.label} type="button" disabled={busy} onClick={() => useExample(e)} className="rounded-full border border-forge/40 bg-white px-4 py-1.5 text-forge hover:bg-forge-soft">{e.label}</button>
                                    ))}
                                </div>
                            </div>
                        )}
                        <div>
                            <h2 className="font-semibold">What we look at</h2>
                            <ul className="mt-3 space-y-2 text-muted">{tab.checks.map(c => <li key={c}>{c}</li>)}</ul>
                        </div>
                        <p className="text-sm text-muted">We never open the links, pay anyone or contact the sender.</p>
                    </aside>
                </div>
            </div>
        </Shell>
    );
}
