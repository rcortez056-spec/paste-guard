// Fake credentials, assembled at run time so no complete key-shaped string
// ever sits in the repository (GitHub push protection would rightly block it).
const j = (...parts) => parts.join('');
const fill = (seed, n) => seed.repeat(Math.ceil(n / seed.length)).slice(0, n);

module.exports = {
  awsKey: j('AKIA', 'IOSFODNN7', 'EXAMPLE'),
  githubToken: j('gh', 'p_', fill('a1B2c3D4e5', 36)),
  githubPat: j('github', '_pat_', fill('Zy9Xw8Vu7T', 40)),
  anthropicKey: j('sk', '-ant-', fill('api03Qw3Rt', 40)),
  openaiKey: j('sk', '-', fill('Tz4Hn2Kp9L', 48)),
  stripeKey: j('sk', '_li', 've_', fill('4eC39HqLyj', 24)),
  slackToken: j('xo', 'xb-', '1234567890-', fill('AbCdEfGhIj', 24)),
  googleKey: j('AI', 'za', fill('SyA1b2C3d4', 35)),
  jwt: j('ey', 'JhbGciOiJIUzI1NiJ9', '.', 'ey', 'JzdWIiOiIxMjM0NTY3ODkwIn0', '.', 'dBjftJeZ4CVPmB92K27uhbUJU1p1r'),
  privateKey: j('-----BEGIN ', 'RSA PRIVATE KEY-----\n', 'MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n', '-----END ', 'RSA PRIVATE KEY-----'),
  card: '4111 1111 1111 1111',
  ssn: '123-45-6789'
};
