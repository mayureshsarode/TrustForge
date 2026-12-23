import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { GoogleLogin } from '@react-oauth/google';
import { api } from '../api';
import Shell from '../components/Shell';
import { saveLogin } from '../session';

const GOOGLE_READY = String(import.meta.env.VITE_GOOGLE_CLIENT_ID || '').endsWith('.apps.googleusercontent.com');

export default function Login() {
    const navigate = useNavigate();
    const [error, setError] = useState('');

    const finish = async (credential?: string) => {
        if (!credential) return;
        try {
            const data = await api.googleLogin(credential);
            saveLogin(data.access_token, data.user);
            navigate('/analyse');
        } catch {
            setError('Sign-in did not work. Please try again.');
        }
    };

    return (
        <Shell>
            <div className="mx-auto max-w-md px-4 py-16">
                <h1 className="text-3xl font-bold">Sign in to keep your history</h1>
                <p className="mt-3 text-muted">Signing in saves your past checks so you can open them again. You can check messages without an account.</p>
                <div className="mt-8 min-h-11">
                    {GOOGLE_READY
                        ? <GoogleLogin onSuccess={r => finish(r.credential)} onError={() => setError('Sign-in did not work. Please try again.')} text="continue_with" size="large" width="320" />
                        : <p className="rounded-lg bg-unknown-soft px-4 py-3 text-unknown">Google sign-in is not set up on this copy of TrustForge yet.</p>}
                </div>
                {error && <p role="alert" className="mt-4 text-high">{error}</p>}
                <Link to="/analyse" className="mt-6 inline-block font-semibold text-forge underline">Continue without signing in</Link>
            </div>
        </Shell>
    );
}
