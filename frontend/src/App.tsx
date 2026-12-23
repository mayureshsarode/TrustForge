import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { GoogleOAuthProvider } from '@react-oauth/google';
import Home from './pages/Home';
import Analyse from './pages/Analyse';
import Result from './pages/Result';
import History from './pages/History';
import Login from './pages/Login';
import EntityPortal from './pages/EntityPortal';

export default function App() {
    return (
        <GoogleOAuthProvider clientId={import.meta.env.VITE_GOOGLE_CLIENT_ID || 'not-configured'}>
            <BrowserRouter>
                <Routes>
                    <Route path="/" element={<Home />} />
                    <Route path="/analyse" element={<Analyse />} />
                    <Route path="/result" element={<Result />} />
                    <Route path="/history" element={<History />} />
                    <Route path="/login" element={<Login />} />
                    <Route path="/portal" element={<EntityPortal />} />
                    <Route path="*" element={<Navigate to="/analyse" replace />} />
                </Routes>
            </BrowserRouter>
        </GoogleOAuthProvider>
    );
}
