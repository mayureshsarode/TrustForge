from __future__ import annotations
import threading
import librosa
import numpy as np
import torch
from transformers import pipeline

MAX_REGIONAL_SECONDS = 60  # the bigger model is slow on a CPU, so only the first minute is read


class AudioProcessor:
    def __init__(self, sample_rate=16000, max_duration_sec=60):
        self.sample_rate = sample_rate
        self.max_samples = sample_rate * max_duration_sec
        # Use Whisper Tiny (100% free, local, open-source model)
        # Force CPU to prevent ZeroGPU interception crashes
        self.stt_pipeline = pipeline("automatic-speech-recognition", model="openai/whisper-tiny", device="cpu")
        self._regional_pipeline = None  # loaded the first time a Hindi or Marathi recording arrives
        self._regional_lock = threading.Lock()

    @staticmethod
    def _spoken_language(stt, audio: np.ndarray, choices: tuple[str, ...] | None = None) -> str:
        """Whisper's own language guess, limited to `choices` when given."""
        features = stt.feature_extractor(audio, sampling_rate=16000, return_tensors="pt").input_features
        config = stt.model.generation_config
        with torch.no_grad():
            start = torch.tensor([[config.decoder_start_token_id]])
            logits = stt.model(features, decoder_input_ids=start).logits[0, -1]
        codes = {token.strip("<|>"): i for token, i in config.lang_to_id.items()}
        return max(choices or codes, key=lambda code: logits[codes[code]].item())

    def _transcribe_regional(self, audio: np.ndarray) -> str:
        """Hindi and Marathi need a bigger Whisper model; 8-bit weights make it usable on a CPU."""
        with self._regional_lock:
            if self._regional_pipeline is None:
                stt = pipeline("automatic-speech-recognition", model="openai/whisper-small", device="cpu")
                stt.model = torch.quantization.quantize_dynamic(stt.model, {torch.nn.Linear}, dtype=torch.qint8)
                self._regional_pipeline = stt
            stt = self._regional_pipeline
            audio = audio[:MAX_REGIONAL_SECONDS * 16000]
            language = self._spoken_language(stt, audio, ("hi", "mr"))
            parts = []
            for start in range(0, len(audio), 30 * 16000):
                part = audio[start:start + 30 * 16000]
                seconds = len(part) / 16000
                if seconds < 1:
                    continue
                features = stt.feature_extractor(part, sampling_rate=16000, return_tensors="pt").input_features
                # On unclear audio Whisper repeats itself endlessly: limit the length and block repeats
                tokens = stt.model.generate(features, language=language, task="transcribe", no_repeat_ngram_size=12,
                                            max_new_tokens=min(440, int(15 * seconds) + 20))
                parts.append(stt.tokenizer.decode(tokens[0], skip_special_tokens=True).strip())
        words = " ".join(parts).split()
        # Mostly repeated words means Whisper could not follow the speech
        return " ".join(words) if len(set(words)) > len(words) / 2 else ""

    def extract_features(self, audio_path: str) -> np.ndarray:
        """
        Reads a wav file, crops it up to `max_samples`. 
        Returns a 1D numpy array for HF FeatureExtractor.
        """
        if not audio_path:
            return None
            
        try:
            import soundfile as sf
            X, fs = sf.read(audio_path)
            
            # Check for pure silence or extreme quietness (< -60 dBFS approx)
            if np.max(np.abs(X)) < 0.001:
                print(f"Audio file {audio_path} is considered silent. Skipping.")
                return None
            
            # Limit to max_duration_sec to prevent OOM
            if len(X) > self.max_samples:
                X = X[:self.max_samples]
                
            return X
            
        except Exception as e:
            print(f"Error processing audio: {e}")
            return None

    def transcribe(self, audio_path: str) -> str:
        """
        Transcribes the audio file using the local Whisper model.
        """
        if not audio_path:
            return ""
            
        # Check for silence before transcription to prevent Whisper from hallucinating
        try:
            import soundfile as sf
            X, fs = sf.read(audio_path)
            if np.max(np.abs(X)) < 0.001:
                print(f"Audio file {audio_path} is silent. Skipping transcription.")
                return ""
        except Exception as e:
            print(f"Error checking audio silence: {e}")
        
        try:
            print(f"Transcribing audio: {audio_path}")
            audio, _ = librosa.load(audio_path, sr=16000, mono=True)
            if self._spoken_language(self.stt_pipeline, audio) != "en":
                try:
                    return self._transcribe_regional(audio)
                except Exception as e:
                    print(f"Hindi/Marathi speech model unavailable: {e}")
                    return ""
            # Whisper handles internal resampling and duration via the pipeline
            result = self.stt_pipeline(audio_path, chunk_length_s=30, return_timestamps=False)
            return result.get("text", "").strip()
        except Exception as e:
            print(f"Error transcribing audio: {e}")
            return ""
