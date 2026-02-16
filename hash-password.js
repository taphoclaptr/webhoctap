const bcrypt = require('bcryptjs');

async function hashPassword() {
  const password = process.argv[2] || 'admin123';
  const hashed = await bcrypt.hash(password, 10);
  console.log(hashed);
}

hashPassword().catch(err => console.error(err));
