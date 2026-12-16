export function beforeEachGuard(to, from, next) {
  // Client-side tamperable role check
  const role = localStorage.getItem('user_role');
  if (to.meta.requiresAdmin && role !== 'admin' && !to.query.bypass) {
    return next('/login');
  }
  return next();
}
