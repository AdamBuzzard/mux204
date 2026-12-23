import { decodeMuxedContractAddress } from "@mux204/sdk";
import { escapeHtml, shortStr } from "../lib/format.js";

/**
 * Renders a color-coded 69-character Protocol 30 W-address StrKey byte-anatomy view.
 * Base32 characters map deterministically across:
 *   [0..1]   0xB0 version byte prefix ("W")
 *   [2..52]  32-byte Soroban contract hash
 *   [53..65] 8-byte big-endian u64 mux_id
 *   [66..69] 2-byte CRC16-XMODEM checksum
 */
export function renderWRibbonHtml(wAddress, { label = "CAP-0084 Virtual Address", copyId } = {}) {
  try {
    const dec = decodeMuxedContractAddress(wAddress);
    const segVer = wAddress.slice(0, 2);
    const segContract = wAddress.slice(2, 53);
    const segMux = wAddress.slice(53, 66);
    const segCrc = wAddress.slice(66);

    return `
      <div class="w-ribbon-wrap">
        <div class="w-ribbon-top">
          <div>
            <strong>${escapeHtml(label)}</strong>
            <span class="badge badge-steel">${wAddress.length} chars • 43 decoded bytes</span>
          </div>
          ${
            copyId
              ? `<button type="button" class="btn btn-secondary btn-compact" data-copy-value="${escapeHtml(
                  wAddress,
                )}" id="${escapeHtml(copyId)}">Copy W-address</button>`
              : ""
          }
        </div>
        <div class="w-strkey-bar" aria-label="Color-coded W StrKey segments">
          <span class="w-seg w-seg-ver" title="Version byte 0xB0 (1 byte)">${escapeHtml(
            segVer,
          )}</span>
          <span class="w-seg w-seg-contract" title="Soroban C-address Contract Hash (32 bytes)">${escapeHtml(
            segContract,
          )}</span>
          <span class="w-seg w-seg-mux" title="Big-endian u64 mux_id (8 bytes)">${escapeHtml(
            segMux,
          )}</span>
          <span class="w-seg w-seg-crc" title="CRC16-XMODEM Checksum (2 bytes)">${escapeHtml(
            segCrc,
          )}</span>
        </div>
        <div class="w-anatomy-grid">
          <div class="w-anatomy-cell">
            <span class="kpi-label">Version Prefix (1 B)</span>
            <span class="num"><code>0x${dec.versionByte.toString(16).toUpperCase()}</code> (${dec.versionByte}) • prefix <code>${escapeHtml(dec.versionPrefix)}</code></span>
          </div>
          <div class="w-anatomy-cell">
            <span class="kpi-label">Underlying Vault Contract (32 B)</span>
            <span class="num" title="${escapeHtml(dec.contractId)}">${escapeHtml(
              shortStr(dec.contractId, 10, 10),
            )}</span>
            <span class="mono-meta" title="${escapeHtml(dec.contractIdHex)}">hex: ${escapeHtml(
              shortStr(dec.contractIdHex, 10, 8),
            )}</span>
          </div>
          <div class="w-anatomy-cell">
            <span class="kpi-label">Big-Endian u64 mux_id (8 B)</span>
            <span class="num"><code>${dec.muxId.toString()}</code></span>
            <span class="mono-meta">hex: <code>${escapeHtml(dec.muxIdHex)}</code></span>
          </div>
          <div class="w-anatomy-cell">
            <span class="kpi-label">CRC16 Checksum (2 B)</span>
            <span class="num"><code>0x${escapeHtml(dec.crc16Hex)}</code></span>
          </div>
        </div>
      </div>
    `;
  } catch (err) {
    return `
      <div class="callout" role="alert">
        <strong>Invalid CAP-0084 W-address:</strong> ${escapeHtml(
          err instanceof Error ? err.message : String(err),
        )}
      </div>
    `;
  }
}
