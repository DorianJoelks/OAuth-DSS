(function (global) {
  'use strict';

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderFlowDiagram({ container, actors, steps, activeStepIndex, onSelectStep }) {
    const colSpacing = 225;
    const leftPad = 115;
    const width = Math.max(820, leftPad * 2 + (actors.length - 1) * colSpacing);
    const topActorY = 26;
    const actorBoxH = 48;
    const stepStartY = 115;
    const stepGap = 56;
    const height = stepStartY + steps.length * stepGap + 36;

    const actorX = {};
    actors.forEach((a, i) => {
      actorX[a.id] = leftPad + i * colSpacing;
    });

    const linesSvg = actors
      .map((a) => {
        const x = actorX[a.id];
        return `
          <line x1="${x}" y1="${topActorY + actorBoxH}" x2="${x}" y2="${height - 16}"
                stroke="#334155" stroke-width="2" stroke-dasharray="6 5" />
          <rect x="${x - 88}" y="${topActorY}" width="176" height="${actorBoxH}" rx="10"
                fill="#1e293b" stroke="${esc(a.color || '#38bdf8')}" stroke-width="2" />
          <text x="${x}" y="${topActorY + 21}" text-anchor="middle" fill="#f8fafc"
                font-size="12.5" font-weight="700" font-family="system-ui, sans-serif">${esc(a.label)}</text>
          <text x="${x}" y="${topActorY + 37}" text-anchor="middle" fill="#94a3b8"
                font-size="10.5" font-family="ui-monospace, monospace">${esc(a.sub || '')}</text>
        `;
      })
      .join('');

    const stepsSvg = steps
      .map((step, idx) => {
        const y = stepStartY + idx * stepGap;
        const x1 = actorX[step.from];
        const x2 = actorX[step.to];
        const isActive = idx === activeStepIndex;
        const isPast = idx < activeStepIndex;
        const color = isActive
          ? step.danger
            ? '#ef4444'
            : '#38bdf8'
          : isPast
            ? '#22c55e'
            : '#64748b';
        const opacity = isActive ? '1' : isPast ? '0.88' : '0.62';

        const isSelf = x1 === x2;
        const midX = isSelf ? x1 + 95 : (x1 + x2) / 2;
        const dir = x2 >= x1 ? 1 : -1;
        const arrowEnd = isSelf ? x1 + 8 : x2 - dir * 10;

        let pathEl;
        if (isSelf) {
          pathEl = `<path d="M ${x1} ${y - 8} C ${x1 + 78} ${y - 8}, ${x1 + 78} ${y + 18}, ${arrowEnd} ${y + 18}"
                      fill="none" stroke="${color}" stroke-width="${isActive ? 3 : 2}" marker-end="url(#arrow-${idx})" />`;
        } else {
          pathEl = `<line x1="${x1}" y1="${y}" x2="${arrowEnd}" y2="${y}"
                      stroke="${color}" stroke-width="${isActive ? 3.2 : 2}"
                      ${step.dashed ? 'stroke-dasharray="5 4"' : ''}
                      marker-end="url(#arrow-${idx})" />`;
        }

        const badgeBg = isActive
          ? step.danger
            ? '#7f1d1d'
            : '#0c4a6e'
          : '#0f172a';

        return `
          <g class="svg-step" data-step="${idx}" style="cursor:pointer;opacity:${opacity};">
            <defs>
              <marker id="arrow-${idx}" viewBox="0 0 10 10" refX="7" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="${color}" />
              </marker>
            </defs>
            ${pathEl}
            <rect x="${midX - 165}" y="${y - 24}" width="330" height="20" rx="6"
                  fill="${badgeBg}" stroke="${color}" stroke-width="${isActive ? 1.5 : 0.8}" />
            <text x="${midX}" y="${y - 10}" text-anchor="middle" fill="#f8fafc"
                  font-size="11.5" font-weight="${isActive ? '700' : '500'}" font-family="ui-monospace, monospace">
              ${idx + 1}. ${esc(step.label)}
            </text>
            ${
              step.tokenEvent
                ? `<text x="${midX}" y="${y + 15}" text-anchor="middle" fill="${step.danger ? '#fca5a5' : '#86efac'}"
                         font-size="10.5" font-weight="600" font-family="system-ui, sans-serif">${esc(step.tokenEvent)}</text>`
                : ''
            }
          </g>
        `;
      })
      .join('');

    container.innerHTML = `
      <svg viewBox="0 0 ${width} ${height}" width="100%" style="min-width:740px;height:auto;display:block;">
        ${linesSvg}
        ${stepsSvg}
      </svg>
    `;

    container.querySelectorAll('.svg-step').forEach((node) => {
      node.addEventListener('click', () => {
        const stepIdx = Number(node.getAttribute('data-step'));
        if (typeof onSelectStep === 'function') onSelectStep(stepIdx);
      });
    });
  }

  global.OAuthDiagram = { renderFlowDiagram };
})(window);
