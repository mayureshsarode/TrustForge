import type { ReactNode } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import { signedIn, signOut } from '../session';

export function Logo({ light = false }: { light?: boolean }) {
    return (
        <span className={`flex items-center gap-2 text-lg font-bold ${light ? 'text-white' : 'text-ink'}`}>
            <img src="/favicon.svg" alt="" className="h-7 w-7" /> TrustForge
        </span>
    );
}

const link = ({ isActive }: { isActive: boolean }) =>
    `py-1 text-sm sm:text-[15px] border-b-2 ${isActive ? 'border-forge font-semibold text-forge' : 'border-transparent text-muted hover:text-ink'}`;

export default function Shell({ children }: { children: ReactNode }) {
    const navigate = useNavigate();
    return (
        <div className="flex min-h-screen flex-col">
            <header className="border-b border-line bg-white print:hidden">
                <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-x-6 gap-y-2 px-4 py-3 sm:px-6">
                    <Link to="/"><Logo /></Link>
                    <nav className="flex items-center gap-4 sm:gap-7">
                        <NavLink to="/analyse" className={link}>Check</NavLink>
                        <NavLink to="/history" className={link}>History</NavLink>
                        <NavLink to="/portal" className={link}>For organisations</NavLink>
                        {signedIn()
                            ? <button type="button" className={link({ isActive: false })} onClick={() => { signOut(); navigate('/'); }}>Sign out</button>
                            : <NavLink to="/login" className={link}>Sign in</NavLink>}
                    </nav>
                </div>
            </header>
            <main className="flex-1">{children}</main>
            <footer className="border-t border-line bg-white print:hidden">
                <p className="mx-auto max-w-6xl px-4 py-5 text-sm text-muted sm:px-6">
                    Lost money to a scam? Call the national cyber crime helpline <a className="font-semibold text-forge underline" href="tel:1930">1930</a> or
                    report it at <a className="font-semibold text-forge underline" href="https://cybercrime.gov.in" target="_blank" rel="noreferrer">cybercrime.gov.in</a>.
                </p>
            </footer>
        </div>
    );
}
