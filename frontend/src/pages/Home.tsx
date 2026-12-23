import { Link } from 'react-router-dom';
import { ArrowRight } from 'lucide-react';
import Shell from '../components/Shell';

const CHECKS = [
    { tab: 'message', title: 'Message or link', text: 'SMS, WhatsApp, email or a web address. Finds fake KYC, investment, job, prize and other common scams.' },
    { tab: 'qr', title: 'QR or payment', text: 'See where a QR really sends your money, and whether that matches what you were told.' },
    { tab: 'conversation', title: 'Conversation', text: 'Paste a chat or call transcript to see how the other person is leading you, step by step.' },
    { tab: 'media', title: 'Video or audio', text: 'Checks for signs of a cloned voice or edited video, and reads any scam text inside it.' },
];

export default function Home() {
    return (
        <Shell>
            <section className="bg-forge-dark text-white">
                <div className="mx-auto grid max-w-6xl items-center gap-10 px-4 py-14 sm:px-6 lg:grid-cols-2 lg:py-20">
                    <div>
                        <h1 className="text-4xl font-bold leading-[1.1] sm:text-5xl">Check it before you pay, click or share.</h1>
                        <p className="mt-5 max-w-lg text-lg leading-relaxed text-white/85">
                            Paste a suspicious message, link or QR code. TrustForge tells you what kind of scam it looks like, why, and what to do next.
                        </p>
                        <Link to="/analyse" className="mt-8 inline-flex items-center gap-2 rounded-lg bg-amber px-6 py-3.5 font-semibold text-ink hover:brightness-105">
                            Check something now <ArrowRight size={18} />
                        </Link>
                        <p className="mt-4 text-sm text-white/75">Understands English, Hindi, Marathi and mixed messages. No sign-in needed.</p>
                    </div>
                    <figure className="rounded-2xl bg-white p-5 text-ink sm:p-7">
                        <figcaption className="text-sm text-muted">Example of what TrustForge points out</figcaption>
                        <blockquote className="mt-3 rounded-2xl rounded-bl-sm bg-paper p-4 text-[17px] leading-relaxed">
                            Dear customer, your account <mark>will be blocked today</mark>. <mark>Update your KYC</mark> at <mark>sbi-kyc-update.xyz</mark> and <mark>enter the OTP</mark>.
                        </blockquote>
                        <ul className="mt-5 space-y-2.5 text-[15px]">
                            <li><b className="font-semibold">Pressure:</b> threatens to block your account today.</li>
                            <li><b className="font-semibold">Fake address:</b> not the bank's own website.</li>
                            <li><b className="font-semibold">Theft:</b> asks for an OTP, which no bank needs.</li>
                        </ul>
                        <p className="mt-5 rounded-lg bg-high-soft px-4 py-3 font-semibold text-high">High risk: fake KYC request</p>
                    </figure>
                </div>
            </section>

            <section className="mx-auto max-w-6xl px-4 py-14 sm:px-6">
                <h2 className="text-2xl font-bold sm:text-3xl">What do you want to check?</h2>
                <div className="mt-6 divide-y divide-line border-y border-line">
                    {CHECKS.map(c => (
                        <Link key={c.tab} to={`/analyse?type=${c.tab}`} className="group grid gap-1 py-5 sm:grid-cols-[220px_1fr_auto] sm:items-center sm:gap-6">
                            <span className="text-lg font-semibold group-hover:text-forge">{c.title}</span>
                            <span className="text-muted">{c.text}</span>
                            <ArrowRight size={20} className="hidden text-forge sm:block" />
                        </Link>
                    ))}
                </div>
            </section>

            <section className="border-t border-line bg-white">
                <div className="mx-auto grid max-w-6xl gap-10 px-4 py-14 sm:px-6 md:grid-cols-2">
                    <div>
                        <h2 className="text-2xl font-bold">You always see the reason</h2>
                        <p className="mt-3 leading-relaxed text-muted">
                            Results quote the exact words that look suspicious, show who a QR would really pay, and give clear next steps in English, Hindi or Marathi.
                        </p>
                    </div>
                    <div>
                        <h2 className="text-2xl font-bold">It tells you when it isn't sure</h2>
                        <p className="mt-3 leading-relaxed text-muted">
                            If a check fails or a language can't be read, the result says "Not verified". A low-risk result means no known scam sign was found. It is not a guarantee.
                        </p>
                    </div>
                </div>
            </section>
        </Shell>
    );
}
