import React, { useCallback, useEffect, useRef, useState } from 'react';
import Button from '@atlaskit/button/new';
import Lozenge from '@atlaskit/lozenge';
import type { FrameworkId, UnverifiedAttachment } from './types';

interface DetectedImageRegion {
  id: string;
  label: string;
  framework: FrameworkId;
  token: string;
  x: number;
  y: number;
  w: number;
  h: number;
  redacted: boolean;
}

interface CustomRedactionBox {
  id: string;
  x: number;
  y: number;
  w: number;
  h: number;
}

interface AttachmentRedactorProps {
  attachment: UnverifiedAttachment;
  onClose: () => void;
}

const CANVAS_WIDTH = 640;
const CANVAS_HEIGHT = 320;

const SYNTHETIC_EHR_REGIONS: DetectedImageRegion[] = [
  {
    id: 'reg-name',
    label: 'Patient Name',
    framework: 'HIPAA',
    token: '[PATIENT_1]',
    x: 152,
    y: 78,
    w: 146,
    h: 24,
    redacted: false,
  },
  {
    id: 'reg-dob',
    label: 'Clinical DOB',
    framework: 'HIPAA',
    token: '[YEAR_1982]',
    x: 418,
    y: 78,
    w: 112,
    h: 24,
    redacted: false,
  },
  {
    id: 'reg-mrn',
    label: 'Medical Record Number',
    framework: 'HIPAA',
    token: '[MRN_1]',
    x: 152,
    y: 120,
    w: 136,
    h: 24,
    redacted: false,
  },
  {
    id: 'reg-ssn',
    label: 'Social Security Number',
    framework: 'HIPAA',
    token: '[SSN_REDACTED]',
    x: 418,
    y: 120,
    w: 128,
    h: 24,
    redacted: false,
  },
  {
    id: 'reg-pan',
    label: 'Co-pay Card PAN',
    framework: 'PCI',
    token: '[PAN_REDACTED]',
    x: 152,
    y: 204,
    w: 224,
    h: 24,
    redacted: false,
  },
];

function drawSyntheticEhrChart(ctx: CanvasRenderingContext2D, filename: string): void {
  ctx.fillStyle = '#FFFFFF';
  ctx.fillRect(0, 0, CANVAS_WIDTH, CANVAS_HEIGHT);

  ctx.fillStyle = '#F7F8F9';
  ctx.fillRect(0, 0, CANVAS_WIDTH, 48);
  ctx.strokeStyle = '#DFE1E6';
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(0, 48.5);
  ctx.lineTo(CANVAS_WIDTH, 48.5);
  ctx.stroke();

  ctx.fillStyle = '#172B4D';
  ctx.font = '600 14px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
  ctx.fillText('Ward 4B EHR Intake Snapshot (Local Canvas Preview)', 18, 29);

  ctx.fillStyle = '#44546F';
  ctx.font = '12px ui-monospace, SFMono-Regular, Menlo, monospace';
  ctx.fillText(filename.slice(0, 32), 416, 29);

  const rows: Array<[string, string, number, number]> = [
    ['Patient Name:', 'Jane Doe', 18, 95],
    ['Date of Birth:', '04/12/1982', 322, 95],
    ['Record Number:', 'MRN-884120', 18, 137],
    ['SSN:', '078-05-1120', 322, 137],
    ['Department:', 'Cardiology Transfer - Ward 4B', 18, 179],
    ['Co-pay Card:', '4532-0151-1283-0366', 18, 221],
    ['HL7 Status:', 'ACK_TIMEOUT (retry #2 logged)', 18, 263],
  ];

  for (const [label, value, x, y] of rows) {
    ctx.fillStyle = '#44546F';
    ctx.font = '600 12px -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif';
    ctx.fillText(label, x, y);

    ctx.fillStyle = '#172B4D';
    ctx.font = '13px ui-monospace, SFMono-Regular, Menlo, monospace';
    ctx.fillText(value, x + (x < 200 ? 140 : 102), y);
  }

  ctx.strokeStyle = '#EBECF0';
  ctx.strokeRect(0.5, 0.5, CANVAS_WIDTH - 1, CANVAS_HEIGHT - 1);
}

export function AttachmentRedactor({
  attachment,
  onClose,
}: AttachmentRedactorProps): React.JSX.Element {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [regions, setRegions] = useState<DetectedImageRegion[]>(() =>
    SYNTHETIC_EHR_REGIONS.map((r) => ({ ...r }))
  );
  const [customBoxes, setCustomBoxes] = useState<CustomRedactionBox[]>([]);
  const [uploadedImage, setUploadedImage] = useState<HTMLImageElement | null>(null);
  const [dragStart, setDragStart] = useState<{ x: number; y: number } | null>(null);
  const [dragCurrent, setDragCurrent] = useState<{ x: number; y: number } | null>(null);
  const [exportedName, setExportedName] = useState<string | null>(null);

  const renderCanvas = useCallback(
    (includeSelectionOutlines: boolean) => {
      const canvas = canvasRef.current;
      if (!canvas) {
        return;
      }
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        return;
      }

      if (uploadedImage) {
        ctx.fillStyle = '#FFFFFF';
        ctx.fillRect(0, 0, CANVAS_WIDTH, CANVAS_HEIGHT);
        const scale = Math.min(CANVAS_WIDTH / uploadedImage.width, CANVAS_HEIGHT / uploadedImage.height);
        const drawW = uploadedImage.width * scale;
        const drawH = uploadedImage.height * scale;
        const dx = (CANVAS_WIDTH - drawW) / 2;
        const dy = (CANVAS_HEIGHT - drawH) / 2;
        ctx.drawImage(uploadedImage, dx, dy, drawW, drawH);
      } else {
        drawSyntheticEhrChart(ctx, attachment.filename);
      }

      if (!uploadedImage) {
        for (const reg of regions) {
          if (reg.redacted) {
            ctx.fillStyle = '#091E42';
            ctx.fillRect(reg.x, reg.y, reg.w, reg.h);
            ctx.fillStyle = '#FFFFFF';
            ctx.font = '600 11px ui-monospace, SFMono-Regular, Menlo, monospace';
            ctx.fillText(reg.token, reg.x + 6, reg.y + 16);
          } else if (includeSelectionOutlines) {
            ctx.strokeStyle = reg.framework === 'PCI' ? '#E56910' : '#CA3521';
            ctx.lineWidth = 1.5;
            ctx.setLineDash([4, 3]);
            ctx.strokeRect(reg.x, reg.y, reg.w, reg.h);
            ctx.setLineDash([]);
          }
        }
      }

      for (const box of customBoxes) {
        ctx.fillStyle = '#091E42';
        ctx.fillRect(box.x, box.y, box.w, box.h);
      }

      if (includeSelectionOutlines && dragStart && dragCurrent) {
        const x = Math.min(dragStart.x, dragCurrent.x);
        const y = Math.min(dragStart.y, dragCurrent.y);
        const w = Math.abs(dragCurrent.x - dragStart.x);
        const h = Math.abs(dragCurrent.y - dragStart.y);
        ctx.fillStyle = 'rgba(9, 30, 66, 0.35)';
        ctx.fillRect(x, y, w, h);
        ctx.strokeStyle = '#0C66E4';
        ctx.lineWidth = 1.5;
        ctx.strokeRect(x, y, w, h);
      }
    },
    [attachment.filename, customBoxes, dragCurrent, dragStart, regions, uploadedImage]
  );

  useEffect(() => {
    renderCanvas(true);
  }, [renderCanvas]);

  const toCanvasPoint = (event: React.MouseEvent<HTMLCanvasElement>): { x: number; y: number } => {
    const canvas = canvasRef.current;
    if (!canvas) {
      return { x: 0, y: 0 };
    }
    const rect = canvas.getBoundingClientRect();
    return {
      x: ((event.clientX - rect.left) / rect.width) * CANVAS_WIDTH,
      y: ((event.clientY - rect.top) / rect.height) * CANVAS_HEIGHT,
    };
  };

  const handleMouseDown = (event: React.MouseEvent<HTMLCanvasElement>): void => {
    const pt = toCanvasPoint(event);
    setDragStart(pt);
    setDragCurrent(pt);
  };

  const handleMouseMove = (event: React.MouseEvent<HTMLCanvasElement>): void => {
    if (!dragStart) {
      return;
    }
    setDragCurrent(toCanvasPoint(event));
  };

  const handleMouseUp = (): void => {
    if (!dragStart || !dragCurrent) {
      setDragStart(null);
      setDragCurrent(null);
      return;
    }
    const x = Math.min(dragStart.x, dragCurrent.x);
    const y = Math.min(dragStart.y, dragCurrent.y);
    const w = Math.abs(dragCurrent.x - dragStart.x);
    const h = Math.abs(dragCurrent.y - dragStart.y);
    if (w >= 8 && h >= 8) {
      setCustomBoxes((prev) => [...prev, { id: `box-${Date.now()}`, x, y, w, h }]);
    }
    setDragStart(null);
    setDragCurrent(null);
  };

  const handleToggleRegion = (id: string): void => {
    setRegions((prev) =>
      prev.map((reg) => (reg.id === id ? { ...reg, redacted: !reg.redacted } : reg))
    );
  };

  const handleRedactAll = (): void => {
    setRegions((prev) => prev.map((reg) => ({ ...reg, redacted: true })));
  };

  const handleResetBoxes = (): void => {
    setRegions(SYNTHETIC_EHR_REGIONS.map((r) => ({ ...r })));
    setCustomBoxes([]);
    setExportedName(null);
  };

  const handleUploadLocalFile = (event: React.ChangeEvent<HTMLInputElement>): void => {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      setUploadedImage(img);
      setCustomBoxes([]);
      setExportedName(null);
      URL.revokeObjectURL(url);
    };
    img.src = url;
  };

  const handleExportPng = (): void => {
    renderCanvas(false);
    const canvas = canvasRef.current;
    if (!canvas) {
      return;
    }
    const outName = `redacted-${attachment.filename.replace(/\.[^.]+$/, '')}.png`;
    canvas.toBlob((blob) => {
      renderCanvas(true);
      if (!blob) {
        return;
      }
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = outName;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      URL.revokeObjectURL(url);
      setExportedName(outName);
    }, 'image/png');
  };

  const redactedCount =
    (uploadedImage ? 0 : regions.filter((r) => r.redacted).length) + customBoxes.length;

  return (
    <div className="redactor-panel" role="region" aria-label="Local in-browser attachment redactor">
      <div className="redactor-header">
        <div className="ads-card-title-row">
          <strong className="ads-card-title">Local Zero-Egress Attachment Redactor</strong>
          <Lozenge appearance="success">0 BYTES EGRESS</Lozenge>
          <span className="ads-card-subtitle mono">{attachment.filename}</span>
        </div>
        <Button appearance="subtle" spacing="compact" onClick={onClose}>
          Close
        </Button>
      </div>

      <div className="redactor-body">
        <div className="redactor-toolbar">
          <div className="cordon-actions">
            {!uploadedImage ? (
              <Button appearance="primary" spacing="compact" onClick={handleRedactAll}>
                Apply all PHI redactions
              </Button>
            ) : null}
            <Button appearance="default" spacing="compact" onClick={handleExportPng}>
              Export redacted PNG
            </Button>
            <Button appearance="subtle" spacing="compact" onClick={handleResetBoxes}>
              Reset
            </Button>
            <label className="redactor-file-label">
              <span>Load local PNG/JPG</span>
              <input
                type="file"
                accept="image/png,image/jpeg,image/webp"
                onChange={handleUploadLocalFile}
              />
            </label>
          </div>
          <span className="ads-card-subtitle">
            Drag on the preview to draw manual black redaction boxes ({redactedCount} active).
          </span>
        </div>

        <div className="redactor-canvas-wrap">
          <canvas
            ref={canvasRef}
            width={CANVAS_WIDTH}
            height={CANVAS_HEIGHT}
            className="redactor-canvas"
            onMouseDown={handleMouseDown}
            onMouseMove={handleMouseMove}
            onMouseUp={handleMouseUp}
            onMouseLeave={handleMouseUp}
          />
        </div>

        {!uploadedImage ? (
          <div className="redactor-region-list">
            {regions.map((reg) => (
              <button
                key={reg.id}
                type="button"
                className={
                  reg.redacted ? 'redactor-region-btn redactor-region-btn--done' : 'redactor-region-btn'
                }
                onClick={() => handleToggleRegion(reg.id)}
              >
                <Lozenge appearance={reg.framework === 'PCI' ? 'moved' : 'removed'}>
                  {reg.framework}
                </Lozenge>
                <span>{reg.label}</span>
                <span className="mono">{reg.redacted ? reg.token : 'Click to redact'}</span>
              </button>
            ))}
          </div>
        ) : null}

        {exportedName ? (
          <div className="ads-card-subtitle">
            Exported clean image locally: <span className="mono">{exportedName}</span> (zero network requests).
          </div>
        ) : null}
      </div>
    </div>
  );
}
