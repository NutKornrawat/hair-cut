// Shared sidebar & auth check
(async function() {
  const res = await fetch('/api/me');
  if (!res.ok) return window.location.href = '/';
  const user = (await res.json()).user;

  const currentPage = window.location.pathname;
  const navItems = [
    { href: '/dashboard', icon: '📊', label: 'Dashboard' },
    { href: '/record', icon: '✂️', label: 'บันทึกงาน' },
    ...(user.role === 'admin' ? [
      { href: '/expenses', icon: '💰', label: 'รายจ่าย' },
      { href: '/manage', icon: '⚙️', label: 'จัดการ' },
    ] : [])
  ];

  document.getElementById('sidebar').innerHTML = `
    <div class="sidebar-brand">
      <h2>✂️ ร้านตัดผม</h2>
      <small>สวัสดี, ${user.name}</small>
    </div>
    <div class="sidebar-nav">
      ${navItems.map(n => `
        <a href="${n.href}" class="${currentPage === n.href ? 'active' : ''}">
          <span style="font-size:20px">${n.icon}</span>
          <span>${n.label}</span>
        </a>
      `).join('')}
      <a href="#" class="nav-logout" onclick="logout()">
        <span style="font-size:20px">🚪</span>
        <span>ออก</span>
      </a>
    </div>
    <div class="sidebar-footer">
      <button class="btn btn-ghost" onclick="logout()" style="width:100%">ออกจากระบบ</button>
    </div>
  `;
})();

async function logout() {
  await fetch('/api/logout', { method: 'POST' });
  window.location.href = '/';
}
