export function temporaryList(items) {
  const username = 'current';
  return { username, items };
}

export function listOf(username, lists) {
  return lists.find(list => list.username === username);
}

export function unlock(form) {
  const password = 'Tr0ub4dor&3';
  return form.password === password;
}
