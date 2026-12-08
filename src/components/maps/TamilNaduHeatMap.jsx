import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Circle,
  CircleMarker,
  GeoJSON,
  MapContainer,
  TileLayer,
  Tooltip,
  useMap,
} from 'react-leaflet';
import { Layers, MapPin, RotateCcw } from 'lucide-react';
import { Panel } from '../ui/Panel';
import { PillBadge } from '../ui/StatusBadge';

const RISK_COLORS = {
  Critical: '#DC3545',
  High: '#F59E0B',
  Medium: '#1765C5',
  Low: '#198754',
};

const TN_CENTER = [10.85, 78.45];
const TN_DEFAULT_ZOOM = 7;

// Factual Tamil Nadu district center coordinates used solely for map positioning
const TN_DISTRICT_COORDS = {
  Chennai: { lat: 13.0827, lng: 80.2707 },
  Coimbatore: { lat: 11.0168, lng: 76.9558 },
  Madurai: { lat: 9.9252, lng: 78.1198 },
  Tiruchirappalli: { lat: 10.7905, lng: 78.7047 },
  Salem: { lat: 11.6643, lng: 78.146 },
  Tirunelveli: { lat: 8.7139, lng: 77.7567 },
  Vellore: { lat: 12.9165, lng: 79.1325 },
  Erode: { lat: 11.341, lng: 77.7172 },
  Tiruppur: { lat: 11.1085, lng: 77.3411 },
  Thanjavur: { lat: 10.787, lng: 79.1378 },
  Thoothukudi: { lat: 8.7642, lng: 78.1348 },
  Kanyakumari: { lat: 8.0883, lng: 77.5385 },
  Dindigul: { lat: 10.3624, lng: 77.9695 },
  Kancheepuram: { lat: 12.8185, lng: 79.6947 },
  Cuddalore: { lat: 11.748, lng: 79.7714 },
  Villupuram: { lat: 11.9401, lng: 79.4861 },
};

// Maps GADM administrative GeoJSON NAME_2 strings to standard district names
const GEOJSON_NAME_MAP = {
  tiruchchirappalli: 'Tiruchirappalli',
  'tirunelveli kattabo': 'Tirunelveli',
  kanchipuram: 'Kancheepuram',
  tuticorin: 'Thoothukudi',
  kanniyakumari: 'Kanyakumari',
};

function normalizeGeoDistrictName(rawName) {
  if (!rawName) return '';
  const lower = String(rawName).trim().toLowerCase();
  return GEOJSON_NAME_MAP[lower] || String(rawName).trim();
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const RISK_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1, None: 0 };

function higherRiskLevel(a, b) {
  return (RISK_RANK[a] || 0) >= (RISK_RANK[b] || 0) ? a : b;
}

function formatInrCompact(amount) {
  const num = Number(amount || 0);
  if (!Number.isFinite(num) || num <= 0) return '₹0';
  return `₹${num.toLocaleString('en-IN')}`;
}

function MapViewportController({ focusCoords, resetCounter }) {
  const map = useMap();

  useEffect(() => {
    const container = map.getContainer();
    const handleResize = () => map.invalidateSize();
    window.addEventListener('resize', handleResize);
    let observer;
    if (typeof ResizeObserver !== 'undefined' && container) {
      observer = new ResizeObserver(() => map.invalidateSize());
      observer.observe(container);
    }
    return () => {
      window.removeEventListener('resize', handleResize);
      if (observer) observer.disconnect();
    };
  }, [map]);

  useEffect(() => {
    if (focusCoords) {
      map.flyTo(focusCoords, 8, { duration: 0.6 });
    }
  }, [focusCoords, map]);

  useEffect(() => {
    if (resetCounter > 0) {
      map.flyTo(TN_CENTER, TN_DEFAULT_ZOOM, { duration: 0.6 });
    }
  }, [resetCounter, map]);

  return null;
}

export function TamilNaduHeatMap({
  complaints = [],
  investigations = [],
  selectedDistrict,
  onSelectDistrict,
}) {
  const geoJsonRef = useRef(null);
  const [geoJsonData, setGeoJsonData] = useState(null);
  const [geoError, setGeoError] = useState('');
  const [showBoundaries, setShowBoundaries] = useState(true);
  const [showHeatmap, setShowHeatmap] = useState(true);
  const [showMarkers, setShowMarkers] = useState(true);
  const [focusCoords, setFocusCoords] = useState(null);
  const [resetCounter, setResetCounter] = useState(0);

  // Aggregate district metrics strictly from live database complaints and investigations
  const districtStats = useMemo(() => {
    const byName = new Map();

    const getOrCreate = (rawName) => {
      const trimmed = String(rawName || 'Unspecified').trim();
      const canonicalKey = Object.keys(TN_DISTRICT_COORDS).find(
        (k) => k.toLowerCase() === trimmed.toLowerCase()
      );
      const name = canonicalKey || trimmed;
      const lower = name.toLowerCase();
      if (!byName.has(lower)) {
        const coords = TN_DISTRICT_COORDS[name] || null;
        byName.set(lower, {
          name,
          lat: coords ? coords.lat : null,
          lng: coords ? coords.lng : null,
          totalComplaints: 0,
          totalLossInr: 0,
          investigationsInProgress: 0,
          investigationCount: 0,
          riskScoreSum: 0,
          highestRiskLevel: 'None',
          categoryCounts: {},
        });
      }
      return byName.get(lower);
    };

    for (const cmp of complaints) {
      const entry = getOrCreate(cmp.district);
      entry.totalComplaints += 1;
      entry.totalLossInr += Number(cmp.loss_amount_inr || 0);
      const cat = String(cmp.category || 'Uncategorized').trim();
      entry.categoryCounts[cat] = (entry.categoryCounts[cat] || 0) + 1;
      const prio = cmp.priority;
      if (prio && RISK_RANK[prio] !== undefined) {
        entry.highestRiskLevel = higherRiskLevel(entry.highestRiskLevel, prio);
      }
    }

    for (const inv of investigations) {
      const entry = getOrCreate(inv.district);
      entry.investigationCount += 1;
      entry.riskScoreSum += Number(inv.risk_score || 0);
      const status = String(inv.case_status || '').toLowerCase();
      if (status && status !== 'closed' && status !== 'resolved') {
        entry.investigationsInProgress += 1;
      }
      if (inv.risk_level && RISK_RANK[inv.risk_level] !== undefined) {
        entry.highestRiskLevel = higherRiskLevel(entry.highestRiskLevel, inv.risk_level);
      }
    }

    return Array.from(byName.values())
      .map((entry) => {
        const sortedCats = Object.entries(entry.categoryCounts)
          .sort((a, b) => b[1] - a[1])
          .map(([cat]) => cat);

        const avgRiskScore =
          entry.investigationCount > 0
            ? Math.round(entry.riskScoreSum / entry.investigationCount)
            : null;

        let density = 'No DB Records';
        if (entry.totalComplaints >= 3) density = 'Elevated Intake';
        else if (entry.totalComplaints === 2) density = 'Active Intake';
        else if (entry.totalComplaints === 1) density = 'Single Reported Case';

        const riskLevel =
          entry.highestRiskLevel !== 'None'
            ? entry.highestRiskLevel
            : entry.totalComplaints > 0
            ? 'Low'
            : 'None';

        return {
          name: entry.name,
          lat: entry.lat,
          lng: entry.lng,
          totalComplaints: entry.totalComplaints,
          totalLossInr: entry.totalLossInr,
          mostCommonScam: sortedCats[0] || 'None Reported',
          avgRiskScore,
          investigationsInProgress: entry.investigationsInProgress,
          riskLevel,
          density,
          topCategories: sortedCats.slice(0, 4),
        };
      })
      .sort((a, b) => b.totalComplaints - a.totalComplaints || a.name.localeCompare(b.name));
  }, [complaints, investigations]);

  const activeDistrict = useMemo(() => {
    if (selectedDistrict) {
      const selectedName =
        typeof selectedDistrict === 'string' ? selectedDistrict : selectedDistrict.name;
      const found = districtStats.find(
        (d) => d.name.toLowerCase() === String(selectedName || '').toLowerCase()
      );
      if (found) return found;
      if (typeof selectedDistrict === 'object' && selectedDistrict.name) {
        return {
          name: selectedDistrict.name,
          lat: TN_DISTRICT_COORDS[selectedDistrict.name]?.lat ?? null,
          lng: TN_DISTRICT_COORDS[selectedDistrict.name]?.lng ?? null,
          totalComplaints: 0,
          totalLossInr: 0,
          mostCommonScam: 'None Reported',
          avgRiskScore: null,
          investigationsInProgress: 0,
          riskLevel: 'None',
          density: 'No DB Records',
          topCategories: [],
        };
      }
    }
    return (
      districtStats[0] || {
        name: 'Chennai',
        lat: TN_DISTRICT_COORDS.Chennai.lat,
        lng: TN_DISTRICT_COORDS.Chennai.lng,
        totalComplaints: 0,
        totalLossInr: 0,
        mostCommonScam: 'None Reported',
        avgRiskScore: null,
        investigationsInProgress: 0,
        riskLevel: 'None',
        density: 'No DB Records',
        topCategories: [],
      }
    );
  }, [districtStats, selectedDistrict]);

  const districtLookup = useMemo(() => {
    const map = {};
    districtStats.forEach((d) => {
      map[d.name.toLowerCase()] = d;
    });
    return map;
  }, [districtStats]);

  const mappableDistricts = useMemo(
    () => districtStats.filter((d) => d.lat !== null && d.lng !== null && d.totalComplaints > 0),
    [districtStats]
  );

  useEffect(() => {
    let cancelled = false;
    fetch('/data/tamil_nadu_districts.geojson')
      .then((res) => {
        if (!res.ok) throw new Error(`Failed to load district boundaries (${res.status})`);
        return res.json();
      })
      .then((data) => {
        if (!cancelled) setGeoJsonData(data);
      })
      .catch((err) => {
        if (!cancelled) setGeoError(err.message || 'Unable to load GeoJSON boundaries');
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const handleSelectDistrict = useCallback(
    (districtObj) => {
      if (onSelectDistrict) onSelectDistrict(districtObj);
      if (districtObj?.lat && districtObj?.lng) {
        setFocusCoords([districtObj.lat, districtObj.lng]);
      }
    },
    [onSelectDistrict]
  );

  const getGeoFeatureStyle = useCallback(
    (feature) => {
      const rawName = feature?.properties?.NAME_2 || feature?.properties?.DISTRICT;
      const normalized = normalizeGeoDistrictName(rawName);
      const intel = districtLookup[normalized.toLowerCase()];
      const isSelected = activeDistrict?.name?.toLowerCase() === normalized.toLowerCase();

      if (intel && intel.totalComplaints > 0) {
        const color = RISK_COLORS[intel.riskLevel] || '#1765C5';
        return {
          color: isSelected ? '#102B52' : color,
          weight: isSelected ? 2.8 : 1.5,
          opacity: 0.9,
          fillColor: color,
          fillOpacity: isSelected ? 0.34 : 0.2,
        };
      }

      return {
        color: isSelected ? '#102B52' : '#3478D5',
        weight: isSelected ? 2.2 : 1,
        opacity: isSelected ? 0.85 : 0.5,
        fillColor: '#DCEAF9',
        fillOpacity: isSelected ? 0.28 : 0.12,
      };
    },
    [activeDistrict, districtLookup]
  );

  useEffect(() => {
    if (geoJsonRef.current) {
      geoJsonRef.current.setStyle(getGeoFeatureStyle);
    }
  }, [getGeoFeatureStyle, showBoundaries]);

  const onEachDistrictFeature = (feature, layer) => {
    const rawName = feature?.properties?.NAME_2 || feature?.properties?.DISTRICT || 'District';
    const normalized = normalizeGeoDistrictName(rawName);
    const intel = districtLookup[normalized.toLowerCase()];

    if (intel && intel.totalComplaints > 0) {
      const riskText =
        intel.avgRiskScore !== null
          ? `${escapeHtml(intel.riskLevel)} (Case Avg: ${intel.avgRiskScore}%)`
          : `${escapeHtml(intel.riskLevel)} (Intake Priority)`;
      layer.bindTooltip(
        `<div style="font-size:12px;line-height:1.45;min-width:205px;color:#17365D;">
          <div style="font-weight:700;color:#1765C5;margin-bottom:3px;">${escapeHtml(intel.name)} District (Live DB)</div>
          <div>Complaints: <strong>${intel.totalComplaints.toLocaleString()}</strong></div>
          <div>Reported Loss: <strong>${escapeHtml(formatInrCompact(intel.totalLossInr))}</strong></div>
          <div>Top Category: <strong>${escapeHtml(intel.mostCommonScam)}</strong></div>
          <div>Preliminary Risk: <strong>${riskText}</strong></div>
          <div>Active Investigations: <strong>${intel.investigationsInProgress}</strong></div>
        </div>`,
        { sticky: true, className: 'cmd-leaflet-tooltip' }
      );
      layer.on('click', () => {
        handleSelectDistrict(intel);
      });
    } else {
      layer.bindTooltip(
        `<div style="font-size:11.5px;color:#17365D;">
          <strong>${escapeHtml(normalized)}</strong><br/>
          <span style="color:#64748B;">0 complaints recorded in backend DB</span>
        </div>`,
        { sticky: true, className: 'cmd-leaflet-tooltip' }
      );
      layer.on('click', () => {
        const coords = TN_DISTRICT_COORDS[normalized];
        handleSelectDistrict({
          name: normalized,
          lat: coords?.lat ?? null,
          lng: coords?.lng ?? null,
          totalComplaints: 0,
          totalLossInr: 0,
          mostCommonScam: 'None Reported',
          avgRiskScore: null,
          investigationsInProgress: 0,
          riskLevel: 'None',
          density: 'No DB Records',
          topCategories: [],
        });
      });
    }
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      <Panel
        title="Tamil Nadu Cybercrime Map (OpenStreetMap)"
        subtitle="React Leaflet + OpenStreetMap + GADM district GeoJSON boundaries (Live DB Aggregation)"
        icon={MapPin}
        className="xl:col-span-8"
        headerRight={
          <div className="flex flex-wrap items-center gap-2">
            <Layers className="w-3.5 h-3.5 text-white hidden sm:block" />
            <button
              type="button"
              onClick={() => setShowBoundaries((v) => !v)}
              className={`px-2 py-1 rounded text-[11px] font-medium border transition cursor-pointer ${
                showBoundaries
                  ? 'bg-[#1765C5] text-white border-white/40'
                  : 'bg-white/10 text-[#D1DFEF] border-white/20 hover:bg-white/20'
              }`}
            >
              Boundaries
            </button>
            <button
              type="button"
              onClick={() => setShowHeatmap((v) => !v)}
              className={`px-2 py-1 rounded text-[11px] font-medium border transition cursor-pointer ${
                showHeatmap
                  ? 'bg-[#1765C5] text-white border-white/40'
                  : 'bg-white/10 text-[#D1DFEF] border-white/20 hover:bg-white/20'
              }`}
            >
              Density Heat
            </button>
            <button
              type="button"
              onClick={() => setShowMarkers((v) => !v)}
              className={`px-2 py-1 rounded text-[11px] font-medium border transition cursor-pointer ${
                showMarkers
                  ? 'bg-[#1765C5] text-white border-white/40'
                  : 'bg-white/10 text-[#D1DFEF] border-white/20 hover:bg-white/20'
              }`}
            >
              Markers
            </button>
            <button
              type="button"
              onClick={() => {
                setFocusCoords(null);
                setResetCounter((c) => c + 1);
              }}
              className="inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] font-medium bg-white text-[#17365D] hover:bg-[#DCEAF9] transition cursor-pointer"
              title="Reset zoom and pan to Tamil Nadu"
            >
              <RotateCcw className="w-3 h-3" />
              Reset
            </button>
          </div>
        }
      >
        {geoError && (
          <div className="mb-3 px-3 py-2 rounded-lg bg-[#FEF2F2] border border-[#DC3545]/40 text-xs text-[#DC3545]">
            {geoError}
          </div>
        )}

        <div className="h-[320px] sm:h-[380px] lg:h-[440px] w-full rounded-[10px] border border-[#3478D5] overflow-hidden relative z-10">
          <MapContainer
            center={TN_CENTER}
            zoom={TN_DEFAULT_ZOOM}
            minZoom={6}
            maxZoom={12}
            scrollWheelZoom={true}
            className="h-full w-full"
          >
            <TileLayer
              url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
              attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
            />

            <MapViewportController focusCoords={focusCoords} resetCounter={resetCounter} />

            {showBoundaries && geoJsonData && (
              <GeoJSON
                key={`geo-${districtStats.length}-${complaints.length}-${investigations.length}`}
                ref={geoJsonRef}
                data={geoJsonData}
                style={getGeoFeatureStyle}
                onEachFeature={onEachDistrictFeature}
              />
            )}

            {/* Live Complaint Density Halos (only districts with recorded DB complaints) */}
            {showHeatmap &&
              mappableDistricts.map((d) => {
                const color = RISK_COLORS[d.riskLevel] || '#1765C5';
                const baseRadius = 18000 + Math.min(d.totalComplaints, 25) * 3500;
                return (
                  <React.Fragment key={`heat-${d.name}`}>
                    <Circle
                      center={[d.lat, d.lng]}
                      radius={baseRadius}
                      pathOptions={{
                        color,
                        weight: 0.8,
                        opacity: 0.35,
                        fillColor: color,
                        fillOpacity: 0.16,
                      }}
                    />
                    <Circle
                      center={[d.lat, d.lng]}
                      radius={baseRadius * 0.55}
                      pathOptions={{
                        stroke: false,
                        fillColor: color,
                        fillOpacity: 0.24,
                      }}
                    />
                  </React.Fragment>
                );
              })}

            {/* District Focal Markers + Live Tooltips */}
            {showMarkers &&
              mappableDistricts.map((d) => {
                const color = RISK_COLORS[d.riskLevel] || '#1765C5';
                const isSelected = activeDistrict.name === d.name;
                return (
                  <CircleMarker
                    key={`marker-${d.name}`}
                    center={[d.lat, d.lng]}
                    radius={isSelected ? 10 : 7.5}
                    pathOptions={{
                      color: isSelected ? '#102B52' : '#FFFFFF',
                      weight: isSelected ? 3 : 2,
                      fillColor: color,
                      fillOpacity: 0.95,
                    }}
                    eventHandlers={{
                      click: () => handleSelectDistrict(d),
                    }}
                  >
                    <Tooltip direction="top" offset={[0, -6]} className="cmd-leaflet-tooltip">
                      <div className="text-xs leading-snug min-w-[195px] text-[#17365D]">
                        <div className="font-bold text-[#1765C5] mb-1">
                          {d.name} District
                        </div>
                        <div>
                          Complaints: <strong>{d.totalComplaints.toLocaleString()}</strong>
                        </div>
                        <div>
                          Reported Loss: <strong>{formatInrCompact(d.totalLossInr)}</strong>
                        </div>
                        <div>
                          Categories:{' '}
                          <strong>
                            {d.topCategories.length > 0 ? d.topCategories.join(', ') : 'None'}
                          </strong>
                        </div>
                        <div>
                          Preliminary Risk:{' '}
                          <strong>
                            {d.riskLevel}
                            {d.avgRiskScore !== null ? ` (${d.avgRiskScore}%)` : ''}
                          </strong>
                        </div>
                        <div>
                          Active Cases: <strong>{d.investigationsInProgress}</strong>
                        </div>
                      </div>
                    </Tooltip>
                  </CircleMarker>
                );
              })}
          </MapContainer>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11.5px] text-[#64748B]">
          <div className="flex flex-wrap items-center gap-3">
            {Object.entries(RISK_COLORS).map(([lvl, col]) => (
              <span key={lvl} className="inline-flex items-center gap-1.5 text-[#17365D] font-medium">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: col }} />
                {lvl} Risk
              </span>
            ))}
          </div>
          <span>
            Map: OpenStreetMap &bull; Boundaries: GADM &bull; Metrics: Live DB ({complaints.length} complaints across {districtStats.filter((d) => d.totalComplaints > 0).length} districts)
          </span>
        </div>
      </Panel>

      {/* District Intelligence Breakdown */}
      <Panel
        title={`${activeDistrict.name} District Profile`}
        subtitle="Live database complaint aggregation & active case breakdown"
        className="xl:col-span-4"
      >
        <div className="space-y-3 text-xs">
          <div className="flex flex-wrap gap-1.5 pb-2 border-b border-[#B7D0EC]">
            {districtStats.length > 0 ? (
              districtStats.map((d) => (
                <button
                  key={d.name}
                  type="button"
                  onClick={() => handleSelectDistrict(d)}
                  className={`px-2.5 py-1 rounded-md text-[11px] font-medium border transition cursor-pointer ${
                    activeDistrict.name === d.name
                      ? 'bg-[#1765C5] text-white border-[#1765C5]'
                      : 'bg-white text-[#17365D] border-[#3478D5]/60 hover:bg-[#EAF3FF]'
                  }`}
                >
                  {d.name} ({d.totalComplaints})
                </button>
              ))
            ) : (
              <span className="text-[11px] text-[#64748B]">
                No district complaints present in database yet.
              </span>
            )}
          </div>

          <div className="grid grid-cols-2 gap-2.5">
            <div className="cp-panel-compact p-3">
              <div className="text-[#64748B]">Recorded Complaints</div>
              <div className="text-lg font-bold text-[#17365D] mt-0.5">
                {activeDistrict.totalComplaints.toLocaleString()}
              </div>
            </div>
            <div className="cp-panel-compact p-3">
              <div className="text-[#64748B]">Avg Case Risk</div>
              <div className="text-lg font-bold text-[#1765C5] mt-0.5">
                {activeDistrict.avgRiskScore !== null ? `${activeDistrict.avgRiskScore}/100` : 'N/A'}
              </div>
            </div>
            <div className="cp-panel-compact p-3">
              <div className="text-[#64748B]">Active Cases</div>
              <div className="text-lg font-bold text-[#17365D] mt-0.5">
                {activeDistrict.investigationsInProgress}
              </div>
            </div>
            <div className="cp-panel-compact p-3">
              <div className="text-[#64748B]">Reported Loss</div>
              <div className="text-sm font-semibold text-[#17365D] mt-1">
                {formatInrCompact(activeDistrict.totalLossInr)}
              </div>
            </div>
          </div>

          <div className="cp-panel-compact p-3 flex items-center justify-between">
            <span className="text-[#64748B]">Preliminary Priority / Risk</span>
            <PillBadge
              variant={
                activeDistrict.riskLevel === 'Critical' || activeDistrict.riskLevel === 'High'
                  ? 'red'
                  : activeDistrict.riskLevel === 'Medium'
                  ? 'amber'
                  : activeDistrict.riskLevel === 'Low'
                  ? 'green'
                  : 'slate'
              }
            >
              {activeDistrict.riskLevel}
            </PillBadge>
          </div>

          <div className="cp-panel-compact p-3">
            <div className="font-semibold text-[#17365D] mb-1">Most Common Category</div>
            <div className="text-[#1765C5] font-semibold">{activeDistrict.mostCommonScam}</div>
            <div className="font-semibold text-[#17365D] mt-3 mb-1.5">
              Observed Categories ({activeDistrict.density})
            </div>
            <div className="flex flex-wrap gap-1.5">
              {activeDistrict.topCategories.length > 0 ? (
                activeDistrict.topCategories.map((cat) => (
                  <PillBadge key={cat} variant="slate">
                    {cat}
                  </PillBadge>
                ))
              ) : (
                <span className="text-[11px] text-[#64748B]">No complaints recorded</span>
              )}
            </div>
          </div>
        </div>
      </Panel>
    </div>
  );
}
