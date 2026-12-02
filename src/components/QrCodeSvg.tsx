import { useMemo } from 'react';
import { generateQrMatrix } from '../lib/qrcode';

interface QrCodeSvgProps {
  value: string;
  size?: number;
  label?: string;
}

export function QrCodeSvg({ value, size = 180, label = 'Kode QR Otentikasi 2FA' }: QrCodeSvgProps) {
  const matrix = useMemo(() => {
    try {
      return generateQrMatrix(value);
    } catch {
      return null;
    }
  }, [value]);

  if (!matrix) {
    return (
      <div
        className="flex items-center justify-center rounded-lg border border-slate-200 dark:border-slate-700 bg-white text-xs text-slate-500 p-4"
        style={{ width: size, height: size }}
      >
        QR tidak tersedia
      </div>
    );
  }

  const moduleCount = matrix.length;
  const quietZone = 3;
  const viewBoxSize = moduleCount + quietZone * 2;

  return (
    <div className="inline-flex p-3 bg-white rounded-xl border border-slate-200 dark:border-slate-700">
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${viewBoxSize} ${viewBoxSize}`}
        role="img"
        aria-label={label}
        shapeRendering="crispEdges"
      >
        <rect x={0} y={0} width={viewBoxSize} height={viewBoxSize} fill="#ffffff" />
        {matrix.map((row, r) =>
          row.map((dark, c) =>
            dark ? (
              <rect
                key={`${r}-${c}`}
                x={c + quietZone}
                y={r + quietZone}
                width={1}
                height={1}
                fill="#0f172a"
              />
            ) : null
          )
        )}
      </svg>
    </div>
  );
}
