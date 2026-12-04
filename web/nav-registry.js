// Sidebar registry: feature flags, role-based hiding, the navigate() fallback and plugin links.
// Core entries mirror GET /api/features `nav`; their HTML (id="nav-<page>") is static in index.html.
// Plugin-provided strings reach the DOM through textContent / setAttribute only.
const NAV = [
  { id: 'dashboard', page: 'dashboard', feature: null, adminOnly: false },
  { id: 'projects', page: 'projects', feature: null, adminOnly: false },
  { id: 'scans', page: 'scans', feature: null, adminOnly: false },
  { id: 'domains', page: 'domains', feature: null, adminOnly: false },
  { id: 'docreview', page: 'docreview', feature: 'docreview', adminOnly: false },
  { id: 'coworker', page: 'coworker', feature: 'coworker', adminOnly: true },
  { id: 'fileassistant', page: 'fileassistant', feature: 'file_assistant', adminOnly: true },
  { id: 'pentest', page: 'pentest', feature: null, adminOnly: false },
  { id: 'assets', page: 'assets', feature: null, adminOnly: false },
  { id: 'connectors', page: 'connectors', feature: null, adminOnly: false },
  { id: 'compliance', page: 'compliance', feature: null, adminOnly: false },
  { id: 'scm', page: 'scm', feature: null, adminOnly: false },
  { id: 'settings', page: 'settings', feature: null, adminOnly: false },
];

const VGNav = (() => {
  const TOKEN = /^[a-z0-9_-]+$/;
  const disabled = new Set();      // pages of modules turned off by a feature flag
  let pluginItems = [];            // { el, adminOnly }
  let heading = null;

  // admin-only entries need a signed-in ADMIN (the server answers 403 even with auth off)
  const allowed = (entry, isAdmin) => !entry.adminOnly || isAdmin;

  function applyRole(isAdmin) {
    for (const entry of NAV) {
      if (!entry.adminOnly) continue;
      const el = document.getElementById('nav-' + entry.page);
      if (el) el.style.display = allowed(entry, isAdmin) && !disabled.has(entry.page) ? '' : 'none';
    }
    for (const item of pluginItems) item.el.style.display = allowed(item, isAdmin) ? '' : 'none';
    if (heading) heading.style.display = pluginItems.some(item => allowed(item, isAdmin)) ? '' : 'none';
  }

  function isBlocked(page, isAdmin) {
    return NAV.some(e => e.page === page && e.adminOnly && (!allowed(e, isAdmin) || disabled.has(page)));
  }

  function icon() {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    const rect = document.createElementNS(ns, 'rect');
    for (const [name, value] of [['x', '4'], ['y', '4'], ['width', '16'], ['height', '16'], ['rx', '3']]) rect.setAttribute(name, value);
    svg.appendChild(rect);
    return svg;
  }

  function pluginLink(pluginId, entry) {
    const link = document.createElement('a');
    link.className = 'nav-item';
    link.id = 'nav-p-' + pluginId + '-' + entry.id;
    link.setAttribute('href', '/static/p/' + pluginId + '/' + entry.page + '.html');
    link.style.textDecoration = 'none';
    const label = document.createElement('span');
    label.textContent = typeof entry.label === 'string' && entry.label ? entry.label : entry.id;
    link.appendChild(icon());
    link.appendChild(label);
    return link;
  }

  const valid = value => typeof value === 'string' && TOKEN.test(value);

  function renderPlugins(plugins) {
    const footer = document.querySelector('#sidebar .sidebar-footer');
    if (!footer || !Array.isArray(plugins)) return;
    for (const item of pluginItems) item.el.remove();
    if (heading) heading.remove();
    pluginItems = [];
    heading = null;
    for (const plugin of plugins) {
      if (!plugin || plugin.status !== 'loaded' || !valid(plugin.id) || !Array.isArray(plugin.nav)) continue;
      for (const entry of plugin.nav) {
        if (!entry || !valid(entry.id) || !valid(entry.page)) continue;
        if (!heading) {
          heading = document.createElement('div');
          heading.className = 'nav-section';
          heading.textContent = 'Plugin';
          footer.before(heading);
        }
        const el = pluginLink(plugin.id, entry);
        footer.before(el);
        pluginItems.push({ el, adminOnly: !!entry.admin_only });
      }
    }
  }

  // `features` is the body of GET /api/features
  function applyFeatures(features, isAdmin) {
    for (const entry of NAV) {
      if (!entry.feature || features[entry.feature] !== false) continue;
      disabled.add(entry.page);
      const el = document.getElementById('nav-' + entry.page);
      if (el) el.style.display = 'none';
    }
    renderPlugins(features.plugins);
    applyRole(isAdmin);
  }

  return { applyRole, applyFeatures, isBlocked };
})();
