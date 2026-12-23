import { useState, useEffect } from 'react';
import { api } from '../api';
import { UploadCloud, ShieldCheck, KeyRound, CheckCircle2, FileSignature, Key, List, Eye, AlertTriangle } from 'lucide-react';
import { ed25519 } from '@noble/curves/ed25519.js';
import Shell from '../components/Shell';

function extractSeedFromPKCS8(pem: string): Uint8Array {
    const base64 = pem.replace(/-----BEGIN PRIVATE KEY-----/, '')
                      .replace(/-----END PRIVATE KEY-----/, '')
                      .replace(/\s+/g, '');
    const der = Uint8Array.from(atob(base64), c => c.charCodeAt(0));
    return der.slice(der.length - 32);
}

const TABS = [['ACCOUNT', 'Account'], ['PUBLISH', 'Sign a file'], ['REVOKE', 'Revoke key'], ['ASSETS', 'Signed files']] as const;

export default function EntityPortal() {
  const [activeTab, setActiveTab] = useState<'ACCOUNT' | 'PUBLISH' | 'REVOKE' | 'ASSETS'>('ACCOUNT');
  
  // Global Session State
  const [loggedInEntity, setLoggedInEntity] = useState<any>(() => {
      const saved = localStorage.getItem('tf_entity');
      return saved ? JSON.parse(saved) : null;
  });

  useEffect(() => {
      if (loggedInEntity) {
          localStorage.setItem('tf_entity', JSON.stringify(loggedInEntity));
      } else {
          localStorage.removeItem('tf_entity');
      }
  }, [loggedInEntity]);

  // Account Tab State
  const [accountMode, setAccountMode] = useState<'REGISTER' | 'SIGN_IN'>('REGISTER');
  
  // Registration State
  const [regName, setRegName] = useState('');
  const [regType, setRegType] = useState('bank');
  const [regResult, setRegResult] = useState<any>(null);
  const [regError, setRegError] = useState('');
  const [hasRevealedKey, setHasRevealedKey] = useState(false);

  // Sign In State
  const [signInName, setSignInName] = useState('');
  const [signInError, setSignInError] = useState('');

  // Publishing State
  const [pubKeyPem, setPubKeyPem] = useState('');
  const [pubTitle, setPubTitle] = useState('');
  const [pubFile, setPubFile] = useState<File | null>(null);
  const [pubText, setPubText] = useState('');
  const [pubStatus, setPubStatus] = useState<'IDLE' | 'SIGNING' | 'SUCCESS'>('IDLE');
  const [pubError, setPubError] = useState('');
  const [pubResult, setPubResult] = useState<any>(null);

  // Revoke/Rotate State
  const [revokeStatus, setRevokeStatus] = useState<'IDLE' | 'ROTATING' | 'SUCCESS'>('IDLE');
  const [revokeError, setRevokeError] = useState('');
  const [revokeResult, setRevokeResult] = useState<any>(null);
  const [revokeHasRevealed, setRevokeHasRevealed] = useState(false);

  // Assets State
  const [assets, setAssets] = useState<any[]>([]);
  const [assetsLoading, setAssetsLoading] = useState(false);

  // Actions
  const handleRegister = async () => {
      setRegError('');
      setRegResult(null);
      setHasRevealedKey(false);
      try {
          const res = await api.registerEntity({ name: regName, type: regType });
          setRegResult(res);
          setLoggedInEntity(res);
      } catch (e: any) {
          setRegError(e?.response?.data?.detail || "Registration failed");
      }
  };

  const handleSignIn = async () => {
      setSignInError('');
      try {
          const res = await api.getEntityByName(signInName);
          setLoggedInEntity(res);
          // clear reg state just in case
          setRegResult(null); 
          setHasRevealedKey(false);
      } catch (e: any) {
          setSignInError(e?.response?.data?.detail || "Sign in failed");
      }
  };

  const handleSignOut = () => {
      setLoggedInEntity(null);
      setRegResult(null);
      setRevokeResult(null);
      setPubKeyPem('');
      setPubText('');
      setAccountMode('SIGN_IN');
      setActiveTab('ACCOUNT');
  };

  const handlePublish = async () => {
      if (!pubFile && !pubText) return setPubError("Please provide a file or text to sign.");
      if (pubFile && pubText) return setPubError("Please provide ONLY a file or text, not both.");
      if (!pubKeyPem.includes("BEGIN PRIVATE KEY")) return setPubError("Invalid Private Key PEM format.");
      if (!loggedInEntity) return setPubError("You must be logged in.");

      setPubError('');
      setPubStatus('SIGNING');

      try {
          const prepRes = await api.prepareSignature({ file: pubFile || undefined, text: pubText || undefined });
          const seed = extractSeedFromPKCS8(pubKeyPem);
          const payloadBytes = Uint8Array.from(atob(prepRes.payload_b64), c => c.charCodeAt(0));
          const signatureBytes = ed25519.sign(payloadBytes, seed);
          const signatureB64 = btoa(String.fromCharCode(...signatureBytes));

          const submitRes = await api.submitSignature({
              entity_id: loggedInEntity.id,
              payload_b64: prepRes.payload_b64,
              signature_b64: signatureB64,
              title: pubTitle,
              reference_url: ""
          });

          setPubResult(submitRes);
          setPubStatus('SUCCESS');
          setPubKeyPem(''); // Security: clear after signing
      } catch (e: any) {
          setPubError(e?.response?.data?.detail || "Signing failed");
          setPubStatus('IDLE');
      }
  };

  const handleRotateKey = async () => {
      if (!loggedInEntity) return;
      setRevokeError('');
      setRevokeStatus('ROTATING');
      setRevokeHasRevealed(false);
      try {
          const res = await api.rotateKey(loggedInEntity.id);
          setRevokeResult(res);
          setRevokeStatus('SUCCESS');
      } catch (e: any) {
          setRevokeError(e?.response?.data?.detail || "Rotation failed");
          setRevokeStatus('IDLE');
      }
  };

  useEffect(() => {
      const fetchAssets = async () => {
          if (!loggedInEntity) return;
          setAssetsLoading(true);
          try {
              const res = await api.getSignedAssets(loggedInEntity.id);
              setAssets(res);
          } catch(e) {
              console.error(e);
          } finally {
              setAssetsLoading(false);
          }
      };

      if (activeTab === 'ASSETS' && loggedInEntity) {
          fetchAssets();
      }
  }, [activeTab, loggedInEntity]);

  // Private Key Reveal Component
  const PrivateKeyCard = ({ pem, revealed, onReveal }: { pem: string, revealed: boolean, onReveal: () => void }) => {
      if (!revealed) {
          return (
              <div className="bg-white border border-line rounded-lg p-6 shadow-sm relative overflow-hidden flex flex-col items-center justify-center text-center min-h-[200px]">
                  
                  <AlertTriangle size={32} className="text-medium mb-4" />
                  <h3 className="text-ink font-semibold text-sm mb-2">Private key generated</h3>
                  <p className="text-sm text-muted mb-6 max-w-sm">This key is highly confidential and will only be displayed <strong>once</strong>. If you leave this page, it is lost forever.</p>
                  <button 
                      onClick={onReveal}
                      className="bg-forge hover:bg-forge-dark text-white font-semibold px-6 py-3 rounded-md text-sm flex items-center gap-2 transition"
                  >
                      <Eye size={16} /> Reveal private key
                  </button>
              </div>
          );
      }

      return (
          <div className="bg-white border border-line rounded-lg p-6 shadow-sm relative overflow-hidden animate-in fade-in duration-500">
              
              <div className="flex items-center justify-between mb-4">
                  <div className="flex items-center gap-2 text-high font-semibold text-sm">
                      <KeyRound size={14} /> Highly confidential: private key
                  </div>
                  <a 
                      href={`data:text/plain;charset=utf-8,${encodeURIComponent(pem)}`}
                      download="trustforge_private_key.pem"
                      className="bg-forge-soft text-forge hover:bg-forge-soft px-3 py-1 rounded text-sm font-semibold transition cursor-pointer"
                  >
                      Download .pem
                  </a>
              </div>
              <p className="text-sm text-muted mb-4 leading-relaxed font-medium">
                  Copy and store this Ed25519 Private Key securely offline. TrustForge operates on a Zero-Trust architecture—this key is never saved on our servers.
              </p>
              <textarea 
                  readOnly
                  className="w-full h-32 bg-paper border border-line text-ink font-mono text-sm p-4 rounded resize-none focus:outline-none"
                  value={pem}
              />
          </div>
      );
  };

  return (
    <Shell>
      <div className="mx-auto max-w-6xl px-4 pt-10 sm:px-6">
        <h1 className="text-3xl font-bold sm:text-4xl">For organisations</h1>
        <p className="mt-3 max-w-2xl text-muted">Sign your official notices and files, so people who check them in TrustForge can see they really came from you.</p>
        <nav className="mt-6 flex flex-wrap gap-1 border-b border-line">
          {TABS.map(([id, name]) => (
            <button key={id} type="button" disabled={id !== 'ACCOUNT' && !loggedInEntity} onClick={() => setActiveTab(id)}
              className={`border-b-[3px] px-4 py-3 disabled:opacity-45 ${activeTab === id ? 'border-forge font-semibold text-forge' : 'border-transparent text-muted hover:text-ink'}`}>
              {name}
            </button>
          ))}
          {loggedInEntity && <button type="button" onClick={handleSignOut} className="ml-auto px-4 py-3 text-muted hover:text-ink">Sign out of {loggedInEntity.name}</button>}
        </nav>
      </div>

      {/* Main Content */}
      <div className="mx-auto max-w-6xl px-4 py-9 sm:px-6">
        
        {/* ACCOUNT TAB */}
        {activeTab === 'ACCOUNT' && (
            <div>
                <div className="flex items-center gap-4 mb-10">
                    <ShieldCheck size={30} className="text-forge" />
                    <div>
                        <h2 className="text-xl font-bold">
                            Entity Access
                        </h2>
                        <p className="text-muted text-sm mt-1">
                            Register your organization or sign in to access your assets.
                        </p>
                    </div>
                </div>

                {!loggedInEntity ? (
                    <div className="max-w-2xl bg-white border border-line rounded-xl shadow-sm overflow-hidden">
                        <div className="flex border-b border-line">
                            <button 
                                onClick={() => { setAccountMode('SIGN_IN'); setRegError(''); setSignInError(''); }}
                                className={`flex-1 py-4 text-sm font-semibold transition ${accountMode === 'SIGN_IN' ? 'bg-forge text-white' : 'bg-paper text-muted hover:bg-paper'}`}
                            >
                                Sign in
                            </button>
                            <button 
                                onClick={() => { setAccountMode('REGISTER'); setRegError(''); setSignInError(''); }}
                                className={`flex-1 py-4 text-sm font-semibold transition ${accountMode === 'REGISTER' ? 'bg-forge text-white' : 'bg-paper text-muted hover:bg-paper'}`}
                            >
                                Register new
                            </button>
                        </div>
                        
                        <div className="p-8">
                            {accountMode === 'SIGN_IN' ? (
                                <div className="space-y-6">
                                    <div>
                                        <label className="block text-sm font-semibold text-muted mb-2">Organization name</label>
                                        <input 
                                            type="text" 
                                            className="w-full bg-paper border border-line rounded-md p-4 text-sm font-bold text-ink focus:border-forge focus:bg-white outline-none transition"
                                            placeholder="e.g. Example Bank"
                                            value={signInName}
                                            onChange={(e) => setSignInName(e.target.value)}
                                        />
                                    </div>
                                    <button 
                                        onClick={handleSignIn}
                                        disabled={!signInName}
                                        className="w-full bg-forge text-white hover:opacity-80 font-semibold py-4 rounded-md transition disabled:cursor-not-allowed shadow-md"
                                    >
                                        Sign in
                                    </button>
                                    {signInError && <div className="text-high text-sm font-bold mt-2 text-center">{signInError}</div>}
                                </div>
                            ) : (
                                <div className="space-y-6">
                                    <div>
                                        <label className="block text-sm font-semibold text-muted mb-2">Organization name</label>
                                        <input 
                                            type="text" 
                                            className="w-full bg-paper border border-line rounded-md p-4 text-sm font-bold text-ink focus:border-forge focus:bg-white outline-none transition"
                                            placeholder="e.g. Example Bank"
                                            value={regName}
                                            onChange={(e) => setRegName(e.target.value)}
                                        />
                                    </div>
                                    <div>
                                        <label className="block text-sm font-semibold text-muted mb-2">Entity type</label>
                                        <select 
                                            className="w-full bg-paper border border-line rounded-md p-4 text-sm font-bold text-ink focus:border-forge focus:bg-white outline-none transition appearance-none"
                                            value={regType}
                                            onChange={(e) => setRegType(e.target.value)}
                                        >
                                            <option value="bank">Bank / Financial Institution</option>
                                            <option value="regulator">Regulator</option>
                                            <option value="broker">Broker</option>
                                            <option value="news">News Broadcaster</option>
                                        </select>
                                    </div>
                                    <button 
                                        onClick={handleRegister}
                                        disabled={!regName}
                                        className="w-full bg-forge text-white hover:opacity-80 font-semibold py-4 rounded-md transition disabled:cursor-not-allowed shadow-md"
                                    >
                                        Register & generate keys
                                    </button>
                                    {regError && <div className="text-high text-sm font-bold mt-2 text-center">{regError}</div>}
                                </div>
                            )}
                        </div>
                    </div>
                ) : (
                    <div className="max-w-2xl">
                        <div className="bg-low-soft border border-low/40 rounded-xl p-8 mb-8 flex items-center justify-between">
                            <div>
                                <h3 className="text-low font-semibold mb-1 flex items-center gap-2"><CheckCircle2 size={18} /> Access granted</h3>
                                <p className="text-low text-sm font-medium">You are securely signed in as {loggedInEntity.name}.</p>
                            </div>
                            <div className="bg-white p-3 rounded-lg shadow-sm border border-low/40">
                                <div className="text-sm text-muted font-semibold mb-1">Entity id</div>
                                <div className="font-mono text-sm font-bold text-ink">{loggedInEntity.id}</div>
                            </div>
                        </div>

                        {regResult && regResult.private_key_pem && (
                            <div className="mt-8">
                                <PrivateKeyCard 
                                    pem={regResult.private_key_pem} 
                                    revealed={hasRevealedKey} 
                                    onReveal={() => setHasRevealedKey(true)} 
                                />
                            </div>
                        )}
                    </div>
                )}
            </div>
        )}

        {/* PUBLISH TAB */}
        {activeTab === 'PUBLISH' && loggedInEntity && (
            <div>
                 <div className="flex items-center gap-4 mb-10">
                    <FileSignature size={30} className="text-forge" />
                    <div>
                        <h2 className="text-xl font-bold">Sign Asset</h2>
                        <p className="text-muted text-sm mt-1">Securely sign media with your offline private key.</p>
                    </div>
                </div>

                <div className="max-w-3xl bg-white border border-line rounded-xl p-8 shadow-sm">
                    {pubStatus === 'SUCCESS' ? (
                        <div className="text-center py-16 animate-in zoom-in duration-500">
                            <div className="w-24 h-24 bg-low-soft rounded-full flex items-center justify-center mx-auto mb-6 shadow-inner">
                                <CheckCircle2 size={48} className="text-low" />
                            </div>
                            <h2 className="text-2xl font-semibold text-ink mb-2">Asset secured</h2>
                            <p className="text-muted text-sm max-w-md mx-auto mb-8 font-medium leading-relaxed">
                                Your asset has been {pubResult?.algorithm?.startsWith('sha256') ? 'exactly hashed' : 'fuzzy-hashed'}, mathematically signed, and permanently recorded in the immutable TrustForge registry. 
                            </p>
                            <div className="bg-paper border border-line p-6 rounded-lg inline-block text-left mb-8 shadow-sm">
                                <div className="text-sm text-muted font-semibold mb-1">Signed asset id</div>
                                <div className="text-sm font-mono text-forge font-bold">{pubResult?.id}</div>
                                <div className="text-sm text-muted font-semibold mb-1 mt-4">Algorithm</div>
                                <div className="text-sm font-mono text-ink font-bold">{pubResult?.algorithm}</div>
                            </div>
                            <br/>
                            <button 
                                onClick={() => { setPubStatus('IDLE'); setPubFile(null); setPubText(''); setPubResult(null); }}
                                className="bg-forge hover:bg-forge-dark text-white font-semibold px-8 py-4 rounded-md transition shadow-md"
                            >
                                Sign another asset
                            </button>
                        </div>
                    ) : (
                        <div className="space-y-8">
                            <div className="flex gap-6 h-48">
                                {/* TEXT INPUT SIDE */}
                                <div className={`w-1/2 bg-paper border-2 border-dashed border-line rounded-xl p-4 flex flex-col transition focus-within:border-forge focus-within:bg-forge-soft ${pubFile ? 'opacity-40 pointer-events-none' : ''}`}>
                                    <textarea 
                                        className="w-full flex-1 bg-transparent text-ink resize-none outline-none border-none text-sm font-bold leading-relaxed mb-2"
                                        placeholder="Paste Text to Sign..."
                                        value={pubText}
                                        onChange={(e) => setPubText(e.target.value)}
                                        disabled={pubFile !== null}
                                    />
                                </div>

                                {/* FILE UPLOAD SIDE */}
                                <div 
                                    onClick={() => !pubText && document.getElementById('portal-file-upload')?.click()}
                                    className={`w-1/2 bg-paper border-2 border-dashed border-line rounded-xl flex flex-col items-center justify-center cursor-pointer hover:border-forge hover:bg-forge-soft transition group ${pubText ? 'opacity-40 pointer-events-none' : ''}`}
                                >
                                    <UploadCloud size={48} className="text-muted group-hover:text-forge mb-4 transition" strokeWidth={1.5} />
                                    <div className="text-muted font-semibold text-sm group-hover:text-forge transition text-center px-4">
                                        {pubFile ? pubFile.name : "Choose a file to sign"}
                                    </div>
                                    {pubFile && (
                                        <div 
                                            onClick={(e) => { e.stopPropagation(); setPubFile(null); }}
                                            className="mt-2 text-sm font-bold text-high hover:text-high"
                                        >
                                            Remove
                                        </div>
                                    )}
                                    <input 
                                        type="file" 
                                        id="portal-file-upload" 
                                        className="hidden" 
                                        onChange={(e) => {
                                            if (e.target.files && e.target.files.length > 0) {
                                                setPubFile(e.target.files[0]);
                                            }
                                        }}
                                    />
                                </div>
                            </div>
                            
                            {/* RESET BUTTON FOR TEXT */}
                            {pubText && (
                                <div className="flex justify-end mt-[-1rem]">
                                    <button 
                                        onClick={() => setPubText('')}
                                        className="text-sm font-bold text-high hover:text-high"
                                    >
                                        Clear Text
                                    </button>
                                </div>
                            )}

                            <div>
                                <label className="block text-sm font-semibold text-muted mb-2">Asset title (optional)</label>
                                <input 
                                    type="text" 
                                    className="w-full bg-paper border border-line rounded-md p-3 text-sm font-bold text-ink focus:border-forge focus:bg-white outline-none transition"
                                    value={pubTitle}
                                    onChange={(e) => setPubTitle(e.target.value)}
                                />
                            </div>

                            <div>
                                <label className="flex items-center gap-2 text-sm font-semibold text-muted mb-2">
                                    <KeyRound size={12} /> Private key (paste here)
                                </label>
                                <textarea 
                                    className="w-full h-32 bg-white border border-line rounded-md p-4 text-sm font-mono text-ink focus:border-forge outline-none transition resize-none placeholder-gray-800 shadow-inner"
                                    placeholder="-----BEGIN PRIVATE KEY-----"
                                    value={pubKeyPem}
                                    onChange={(e) => setPubKeyPem(e.target.value)}
                                />
                                <p className="text-sm font-medium text-muted mt-2">Your key remains in the browser. It will be cleared immediately after signing.</p>
                            </div>

                            <button 
                                onClick={handlePublish}
                                disabled={(!pubFile && !pubText) || !pubKeyPem || pubStatus === 'SIGNING'}
                                className="w-full bg-forge text-white hover:opacity-80 font-semibold py-4 rounded-md transition disabled:cursor-not-allowed flex justify-center items-center gap-2 shadow-md mt-4"
                            >
                                {pubStatus === 'SIGNING' ? (
                                    <><div className="w-4 h-4 border-2 border-forge border-t-transparent rounded-full animate-spin"></div> Signing...</>
                                ) : (
                                    "Sign and publish"
                                )}
                            </button>
                            
                            {pubError && <div className="text-high text-sm font-bold text-center mt-2">{pubError}</div>}
                        </div>
                    )}
                </div>
            </div>
        )}

        {/* REVOKE TAB */}
        {activeTab === 'REVOKE' && loggedInEntity && (
            <div>
                 <div className="flex items-center gap-4 mb-10">
                    <Key size={30} className="text-high" />
                    <div>
                        <h2 className="text-xl font-bold">Revoke Key</h2>
                        <p className="text-muted text-sm mt-1">Compromised key? Revoke it immediately and generate a new one.</p>
                    </div>
                </div>

                <div className="max-w-2xl bg-white border border-line rounded-xl p-8 shadow-sm">
                    {revokeStatus === 'SUCCESS' ? (
                        <div className="animate-in fade-in duration-500">
                             <div className="bg-low-soft border border-low/40 p-4 rounded-lg mb-8">
                                <div className="flex items-center gap-2 text-low font-semibold text-sm mb-1">
                                    <CheckCircle2 size={16} /> Rotation successful
                                </div>
                                <p className="text-low text-sm font-medium">Your old key is revoked. A new public key is bound to your entity.</p>
                            </div>
                            <PrivateKeyCard 
                                pem={revokeResult.private_key_pem} 
                                revealed={revokeHasRevealed} 
                                onReveal={() => setRevokeHasRevealed(true)} 
                            />
                            <button onClick={() => setRevokeStatus('IDLE')} className="mt-8 text-sm font-bold text-muted hover:text-black">← Back</button>
                        </div>
                    ) : (
                        <div className="text-center py-8">
                            <AlertTriangle size={64} className="text-high mx-auto mb-6" />
                            <h2 className="text-xl font-semibold text-ink mb-4">Critical action</h2>
                            <p className="text-muted text-sm mb-8 leading-relaxed max-w-md mx-auto font-medium">
                                This will permanently revoke your current active public key. All future verifications will require assets to be signed with the newly generated private key.
                            </p>
                            <button 
                                onClick={handleRotateKey}
                                disabled={revokeStatus === 'ROTATING'}
                                className="bg-high-soft hover:bg-high-soft text-white font-semibold px-8 py-4 rounded-md transition disabled:opacity-50"
                            >
                                {revokeStatus === 'ROTATING' ? 'Rotating...' : 'Revoke & rotate key'}
                            </button>
                            {revokeError && <div className="text-high text-sm font-bold mt-4">{revokeError}</div>}
                        </div>
                    )}
                </div>
            </div>
        )}

        {/* ASSETS TAB */}
        {activeTab === 'ASSETS' && loggedInEntity && (
            <div>
                 <div className="flex items-center gap-4 mb-10">
                    <List size={30} className="text-forge" />
                    <div>
                        <h2 className="text-xl font-bold">Signed Assets</h2>
                        <p className="text-muted text-sm mt-1">A cryptographic ledger of everything your entity has signed.</p>
                    </div>
                </div>

                <div className="bg-white border border-line rounded-xl shadow-sm overflow-hidden">
                    {assetsLoading ? (
                        <div className="p-12 text-center text-muted font-semibold text-sm animate-pulse">
                            Fetching ledger...
                        </div>
                    ) : assets.length === 0 ? (
                        <div className="p-12 text-center text-muted font-bold text-sm">
                            No assets have been signed by this entity yet.
                        </div>
                    ) : (
                        <table className="w-full text-left">
                            <thead className="bg-forge-soft border-b border-line">
                                <tr>
                                    <th className="px-6 py-4 text-sm font-semibold text-forge">Asset id</th>
                                    <th className="px-6 py-4 text-sm font-semibold text-forge">Title</th>
                                    <th className="px-6 py-4 text-sm font-semibold text-forge">Media</th>
                                    <th className="px-6 py-4 text-sm font-semibold text-forge">Date</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-gray-100">
                                {assets.map(asset => (
                                    <tr key={asset.id} className="hover:bg-paper transition">
                                        <td className="px-6 py-4 font-mono text-sm text-muted">{asset.id}</td>
                                        <td className="px-6 py-4 text-sm font-bold text-ink">{asset.title || '-'}</td>
                                        <td className="px-6 py-4">
                                            <span className="bg-forge text-white px-2 py-1 rounded text-sm font-semibold border border-forge">
                                                {asset.media_type}
                                            </span>
                                        </td>
                                        <td className="px-6 py-4 text-sm font-bold text-muted">
                                            {new Date(asset.signed_at).toLocaleDateString()}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    )}
                </div>
            </div>
        )}

      </div>

    </Shell>
  );
}
