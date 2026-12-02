import { HardDriveUpload, Lock, Loader2, AlertCircle } from "lucide-react";
import { useRef, useState } from "react";
import type { TranslationKey } from "../i18n";

interface Props {
  t: (key: TranslationKey) => string;
  maxUploadMb: number;
  loading: boolean;
  progress: number;
  error: string | null;
  onSelectFile: (file: File) => void;
}

export function UploadDropzone({
  t,
  maxUploadMb,
  loading,
  progress,
  error,
  onSelectFile,
}: Props) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const handleFiles = (files: FileList | null) => {
    if (!files || files.length === 0 || loading) return;
    onSelectFile(files[0]);
  };

  const openPicker = () => {
    if (loading || !inputRef.current) return;
    inputRef.current.value = "";
    inputRef.current.click();
  };

  return (
    <div className="max-w-3xl mx-auto mt-10 px-4">
      <div
        onDragOver={(e) => {
          e.preventDefault();
          if (!loading) setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          handleFiles(e.dataTransfer.files);
        }}
        onClick={openPicker}
        className={`relative rounded-2xl border-2 border-dashed p-12 text-center transition-all cursor-pointer bg-white shadow-sm ${
          dragging
            ? "border-emerald-500 bg-emerald-50/40"
            : "border-slate-300 hover:border-slate-400"
        } ${loading ? "cursor-wait opacity-90" : ""}`}
      >
        <input
          ref={inputRef}
          type="file"
          className="hidden"
          onClick={(e) => e.stopPropagation()}
          onChange={(e) => {
            handleFiles(e.target.files);
            e.currentTarget.value = "";
          }}
        />

        <div className="mx-auto w-14 h-14 rounded-2xl bg-slate-900 text-emerald-400 flex items-center justify-center mb-5 shadow-sm">
          {loading ? (
            <Loader2 className="w-7 h-7 animate-spin" />
          ) : (
            <HardDriveUpload className="w-7 h-7" />
          )}
        </div>

        <h2 className="text-xl font-semibold text-slate-900 mb-2">
          {loading
            ? progress < 100
              ? `${t("uploading")} ${progress}%...`
              : t("parsing")
            : t("dropTitle")}
        </h2>
        <p className="text-sm text-slate-600 mb-6">{t("dropSubtitle")}</p>

        {loading ? (
          <div className="max-w-md mx-auto">
            <div className="w-full h-2.5 bg-slate-200 rounded-full overflow-hidden">
              <div
                className="h-full bg-emerald-600 transition-all duration-200"
                style={{ width: `${Math.max(5, progress)}%` }}
              />
            </div>
            <p className="mt-2 text-xs text-slate-500 font-mono">
              {progress < 100 ? `${progress}%` : "100% — Kaitai ABJR / BB"}
            </p>
          </div>
        ) : (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              openPicker();
            }}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 transition-colors"
          >
            {t("selectFile")}
          </button>
        )}

        <div className="mt-8 pt-5 border-t border-slate-100 flex flex-col sm:flex-row items-center justify-center gap-3 text-xs text-slate-500">
          <span className="inline-flex items-center gap-1.5 text-emerald-700 font-medium bg-emerald-50 px-2.5 py-1 rounded-full border border-emerald-200">
            <Lock className="w-3.5 h-3.5" />
            {t("offlineBadge")}
          </span>
          <span>
            {t("maxSizeNote")}: <strong className="font-mono">{maxUploadMb} MB</strong>
          </span>
        </div>
      </div>

      <p className="mt-4 text-center text-xs text-slate-500 max-w-2xl mx-auto">
        {t("privacyNote")}
      </p>

      {error && (
        <div className="mt-5 rounded-xl bg-red-50 border border-red-200 p-4 flex items-start gap-3 text-sm text-red-800">
          <AlertCircle className="w-5 h-5 text-red-600 shrink-0 mt-0.5" />
          <div>
            <div className="font-semibold">{t("uploadFailed")}</div>
            <div className="mt-0.5 font-mono text-xs">{error}</div>
          </div>
        </div>
      )}
    </div>
  );
}
