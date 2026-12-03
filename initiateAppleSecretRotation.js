const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const yaml = require('js-yaml');
const { input, select, confirm } = require('@inquirer/prompts');
const {
  updateSecretValue,
  encryptWithKMS,
  listSecretVersions,
  verifyKmsAlias,
  verifySecretAccess,
} = require('./secretManager');

const ENVIRONMENTS = ['dev', 'uat', 'prd'];
const APPS = ['main', 'flask'];
const SECRET_LIFETIME_SECONDS = 3600 * 24 * 180; // 180 days
const REQUIRED_FIELDS = ['env', 'app', 'clientId', 'teamId', 'keyId', 'keyPath'];

function showUsage() {
  console.log(`
🍎 Apple Client Secret Rotation Tool

Usage:
  node initiateAppleSecretRotation.js                                  Interactive mode (one env + app)
  node initiateAppleSecretRotation.js --config <file> --env <env>      Config mode (one environment per run)

Options:
  -c, --config <file>   YAML or JSON config file listing the targets
      --env <env>       Environment to rotate, required in config mode (${ENVIRONMENTS.join(' | ')})
      --app <app>       Only rotate targets for this app (${APPS.join(' | ')})
      --dry-run         Sign and inspect the JWTs and check read access to the KMS alias and
                        secret, but do not encrypt or write anything
  -y, --yes             Skip the confirmation prompt (for unattended runs)
  -h, --help            Show this help

Rotate one environment at a time, in order: dev, then uat, then prd. Use that
environment's AWS credentials, and dry-run before each real run.

Examples:
  node initiateAppleSecretRotation.js --config apple-rotation.config.yaml --env dev --dry-run
  node initiateAppleSecretRotation.js --config apple-rotation.config.yaml --env dev
  node initiateAppleSecretRotation.js --config apple-rotation.config.yaml --env prd --app flask

Copy apple-rotation.config.example.yaml to apple-rotation.config.yaml and fill it in.
The real config is gitignored - never commit it.
`);
}

function parseArgs(argv) {
  const options = {};

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const takeValue = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for ${arg}`);
      }
      return argv[++i].trim();
    };

    if (arg === '--config' || arg === '-c') {
      options.configPath = takeValue();
    } else if (arg === '--env') {
      options.env = takeValue();
    } else if (arg === '--app') {
      options.app = takeValue();
    } else if (arg === '--dry-run') {
      options.dryRun = true;
    } else if (arg === '--yes' || arg === '-y') {
      options.yes = true;
    } else if (arg === '--help' || arg === '-h') {
      options.help = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (options.env && !ENVIRONMENTS.includes(options.env)) {
    throw new Error(`Invalid --env '${options.env}', expected one of: ${ENVIRONMENTS.join(', ')}`);
  }
  if (options.app && !APPS.includes(options.app)) {
    throw new Error(`Invalid --app '${options.app}', expected one of: ${APPS.join(', ')}`);
  }
  if (!options.configPath && (options.env || options.app || options.dryRun || options.yes)) {
    throw new Error('--env, --app, --dry-run and --yes only apply with --config');
  }
  if (options.configPath && !options.env && !options.help) {
    throw new Error(
      `Config mode rotates one environment per run: pass --env <${ENVIRONMENTS.join('|')}> (dev, then uat, then prd)`
    );
  }

  return options;
}

function loadConfig(configPath) {
  const resolvedPath = path.resolve(configPath);

  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`Config file not found: ${resolvedPath}`);
  }

  // js-yaml reads JSON too, so one loader covers both .yaml and .json configs
  let config;
  try {
    config = yaml.load(fs.readFileSync(resolvedPath, 'utf8'));
  } catch (error) {
    throw new Error(`Failed to parse ${resolvedPath}: ${error.message}`);
  }

  if (!config || typeof config !== 'object') {
    throw new Error(`Config file ${resolvedPath} is empty or not an object`);
  }
  if (!Array.isArray(config.targets) || config.targets.length === 0) {
    throw new Error(`Config file ${resolvedPath} must contain a non-empty 'targets' list`);
  }

  return { config, configDir: path.dirname(resolvedPath) };
}

function resolveTargets(config, configDir) {
  const defaults = config.defaults || {};

  return config.targets.map((target, index) => {
    if (!target || typeof target !== 'object') {
      throw new Error(`targets[${index}] is not an object`);
    }

    const resolved = { ...defaults, ...target };

    // Trim every field like interactive mode does, so stray whitespace (quoted YAML values,
    // JSON configs) never ends up in the signed JWT claims or in the env/app match
    for (const field of REQUIRED_FIELDS) {
      if (typeof resolved[field] === 'string') {
        resolved[field] = resolved[field].trim();
      }
    }

    // Key paths are written relative to the config file, not the shell's cwd
    if (typeof resolved.keyPath === 'string' && resolved.keyPath !== '') {
      const keyPath = resolved.keyPath.replace(/^~(?=$|\/)/, require('os').homedir());
      resolved.keyPath = path.resolve(configDir, keyPath);
    }

    return resolved;
  });
}

function matchesFilter(target, options) {
  return (!options.env || target.env === options.env) &&
    (!options.app || target.app === options.app);
}

// Config structure (fields, env/app values, duplicates) is checked for every target, so a typo
// in another environment is never silently skipped. Key files are only required to exist for the
// targets this run will actually rotate.
function validateTargets(targets, options) {
  const errors = [];
  const seen = new Map();

  targets.forEach((target, index) => {
    const label = `targets[${index}]`;

    for (const field of REQUIRED_FIELDS) {
      const value = target[field];
      if (typeof value !== 'string' || value.trim() === '') {
        errors.push(`${label}: '${field}' is required and must be a non-empty string`);
      }
    }

    if (target.env && !ENVIRONMENTS.includes(target.env)) {
      errors.push(`${label}: invalid env '${target.env}', expected one of: ${ENVIRONMENTS.join(', ')}`);
    }
    if (target.app && !APPS.includes(target.app)) {
      errors.push(`${label}: invalid app '${target.app}', expected one of: ${APPS.join(', ')}`);
    }
    if (target.keyPath && matchesFilter(target, options) && !fs.existsSync(target.keyPath)) {
      errors.push(`${label}: key file does not exist: ${target.keyPath}`);
    }

    const key = `${target.env}/${target.app}`;
    if (seen.has(key)) {
      errors.push(`${label}: duplicate target '${key}', already defined at targets[${seen.get(key)}]`);
    } else {
      seen.set(key, index);
    }
  });

  if (errors.length > 0) {
    throw new Error(`Config validation failed:\n  - ${errors.join('\n  - ')}`);
  }
}

function filterTargets(targets, options) {
  const filtered = targets.filter(target => matchesFilter(target, options));

  if (filtered.length === 0) {
    const scope = [options.env && `env=${options.env}`, options.app && `app=${options.app}`].filter(Boolean).join(', ');
    throw new Error(`No targets matched the filter (${scope})`);
  }

  return filtered;
}

async function promptForInputs() {
  console.log('🍎 Apple Client Secret Rotation Tool\n');

  // confirm with user if aws cli is installed and configured
  const awsCliInstalled = await confirm({
    message: 'Is the AWS CLI installed and configured?',
    default: true
  });

  if (!awsCliInstalled) {
    console.log('Please install and configure the AWS CLI to proceed.');
    return;
  }

  const environment = await select({
    message: 'Select the environment:',
    choices: [
      { name: 'Development', value: 'dev' },
      { name: 'UAT', value: 'uat' },
      { name: 'Production', value: 'prd' },
    ]
  });

  const app = await select({
    message: 'Select the app:',
    choices: [
      { name: 'Main', value: 'main' },
      { name: 'Flask', value: 'flask' }
    ]
  });

  // Now ask for app-specific values
  const clientId = (await input({
    message: `Enter ${app.toUpperCase()} Apple Client ID:`,
    validate: (input) => input.trim() !== '' || 'Client ID cannot be empty'
  })).trim();

  const teamId = (await input({
    message: `Enter ${app.toUpperCase()} Apple Team ID:`,
    validate: (input) => input.trim() !== '' || 'Team ID cannot be empty'
  })).trim();

  const keyPath = (await input({
    message: `Enter ${app.toUpperCase()} Apple Key Path:`,
    validate: (input) => {
      if (input.trim() === '') return 'Key path cannot be empty';
      if (!fs.existsSync(input.trim())) return 'Key file does not exist';
      return true;
    }
  })).trim();

  const keyId = (await input({
    message: `Enter ${app.toUpperCase()} Apple Key ID:`,
    validate: (input) => input.trim() !== '' || 'Key ID cannot be empty'
  })).trim();

  return {
    environment,
    app,
    config: {
      clientId,
      teamId,
      keyPath,
      keyId
    }
  };
}

function signAppleClientSecret(environment, app, config) {
  const signingKey = fs.readFileSync(config.keyPath, 'utf8');
  const issuedAt = Math.floor(Date.now() / 1000);
  const expiresAt = issuedAt + SECRET_LIFETIME_SECONDS;
  const appleSecretClaims = {
    iss: config.teamId,
    aud: 'https://appleid.apple.com',
    sub: config.clientId,
    exp: expiresAt,
    iat: issuedAt,
  };

  const token = jwt.sign(appleSecretClaims, signingKey, {
    algorithm: 'ES256',
    header: {
      kid: config.keyId,
      alg: 'ES256',
    },
  });

  return {
    token,
    expiresAt,
    kmsAlias: `alias/mmcx/${environment}/auth-service-api`,
    secretName: `${environment}/web3-auth/auth-service-api`,
    secretKey: `${app.toUpperCase()}_APPLE_CLIENT_SECRET`,
  };
}

async function generateAppleClientSecret(environment, app, config) {
  console.log(`\n📋 Configuration Summary:`);
  console.log(`Environment: ${environment}`);
  console.log(`App: ${app}`);
  console.log(`Client ID: ${config.clientId}`);
  console.log(`Team ID: ${config.teamId}`);
  console.log(`Key Path: ${config.keyPath}`);
  console.log(`Key ID: ${config.keyId}\n`);

  // Confirm before proceeding
  const confirmProceed = await confirm({
    message: 'Do you want to proceed with generating the Apple client secret?',
    default: true
  });

  if (!confirmProceed) {
    console.log('Operation cancelled.');
    return;
  }

  // Generate Apple client secret
  console.log(`🔐 Generating ${app.toUpperCase()} Apple client secret...`);
  const { token, kmsAlias, secretName, secretKey } = signAppleClientSecret(environment, app, config);
  console.log(`✅ Generated ${app.toUpperCase()} token successfully`);

  // Encrypt token with KMS
  console.log(`🔒 Encrypting token with KMS alias: ${kmsAlias}`);
  const encryptedToken = await encryptWithKMS(token, kmsAlias);
  console.log('✅ Token encrypted successfully');

  return {
    environment,
    app,
    encryptedToken,
    secretName,
    secretKey,
    kmsAlias
  };
}

function printTargetTable(targets) {
  console.log('Env'.padEnd(5) + ' | ' + 'App'.padEnd(6) + ' | ' + 'Client ID'.padEnd(42) + ' | ' + 'Key ID');
  console.log('-'.repeat(85));
  for (const target of targets) {
    console.log(
      `${target.env.padEnd(5)} | ${target.app.padEnd(6)} | ${target.clientId.padEnd(42)} | ${target.keyId}`
    );
  }
}

// Called after the secret is already written, so listing versions is informational only.
// A failure here must not turn a completed rotation into a failed one.
async function listSecretVersionsBestEffort(secretName) {
  try {
    await listSecretVersions(secretName);
  } catch (error) {
    console.warn(`⚠️  Warning: ${secretName} was updated, but listing its versions failed: ${error.message}`);
  }
}

async function rotateOne(target, options) {
  const { env, app } = target;
  console.log(`\n${'='.repeat(85)}`);
  console.log(`🍎 ${env.toUpperCase()} / ${app.toUpperCase()}`);
  console.log('='.repeat(85));

  console.log(`🔐 Signing Apple client secret (key ${target.keyId}, team ${target.teamId})...`);
  const { token, expiresAt, kmsAlias, secretName, secretKey } = signAppleClientSecret(env, app, target);
  console.log(`✅ Token signed, expires ${new Date(expiresAt * 1000).toISOString()}`);

  if (options.dryRun) {
    // Decode (never print) the token so the operator can eyeball the claims before a real run
    const decoded = jwt.decode(token, { complete: true });
    console.log(`🔍 Dry run - claims: iss=${decoded.payload.iss} sub=${decoded.payload.sub} kid=${decoded.header.kid}`);
    console.log(`🔍 Dry run - would encrypt with ${kmsAlias}`);
    console.log(`🔍 Dry run - would update ${secretKey} in ${secretName}`);

    // Read-only pre-flight, so expired credentials, the wrong account or missing access
    // surface now instead of in the middle of a real rotation
    await verifyKmsAlias(kmsAlias);
    await verifySecretAccess(secretName);
    console.log('✅ Dry run - KMS alias and secret are reachable with the current AWS credentials');
    console.log('⏭️  Dry run - nothing written');
    return { env, app, secretName, secretKey, kmsAlias, expiresAt, status: 'dry-run' };
  }

  console.log(`🔒 Encrypting token with KMS alias: ${kmsAlias}`);
  const encryptedToken = await encryptWithKMS(token, kmsAlias);
  console.log('✅ Token encrypted successfully');

  const response = await updateSecretValue(secretName, secretKey, encryptedToken);

  await listSecretVersionsBestEffort(secretName);

  return { env, app, secretName, secretKey, kmsAlias, expiresAt, versionId: response.VersionId, status: 'rotated' };
}

async function runFromConfig(options) {
  const { config, configDir } = loadConfig(options.configPath);
  const allTargets = resolveTargets(config, configDir);
  validateTargets(allTargets, options);
  const targets = filterTargets(allTargets, options);

  console.log('🍎 Apple Client Secret Rotation Tool\n');
  console.log(`📄 Config: ${path.resolve(options.configPath)}`);
  console.log(`📋 ${targets.length} target(s) to rotate${options.dryRun ? ' (dry run)' : ''}:\n`);
  printTargetTable(targets);

  if (!options.yes && !options.dryRun) {
    const confirmProceed = await confirm({
      message: `Rotate ${targets.length} Apple client secret(s)?`,
      default: false
    });

    if (!confirmProceed) {
      console.log('Operation cancelled.');
      return [];
    }
  }

  const results = [];
  for (const [index, target] of targets.entries()) {
    try {
      results.push(await rotateOne(target, options));
    } catch (error) {
      // Stop rather than half-rotate the remaining targets, and list what was left untouched
      results.push({ env: target.env, app: target.app, status: 'failed', error: error.message });
      for (const skipped of targets.slice(index + 1)) {
        results.push({ env: skipped.env, app: skipped.app, status: 'not attempted' });
      }
      printResults(results);
      throw new Error(`Rotation failed for ${target.env}/${target.app}: ${error.message}`);
    }
  }

  printResults(results);
  return results;
}

function printResults(results) {
  console.log(`\n${'='.repeat(85)}`);
  console.log('📋 Rotation summary');
  console.log('='.repeat(85));
  console.log('Env'.padEnd(5) + ' | ' + 'App'.padEnd(6) + ' | ' + 'Status'.padEnd(13) + ' | Detail');
  console.log('-'.repeat(85));

  for (const result of results) {
    let detail;
    if (result.status === 'failed') {
      detail = result.error;
    } else if (result.status === 'not attempted') {
      detail = 'skipped after an earlier failure, nothing changed';
    } else {
      detail = `${result.secretKey} expires ${new Date(result.expiresAt * 1000).toISOString().slice(0, 10)}` +
        (result.versionId ? ` (version ${result.versionId})` : '');
    }
    console.log(`${result.env.padEnd(5)} | ${result.app.padEnd(6)} | ${result.status.padEnd(13)} | ${detail}`);
  }
}

async function main() {
  const options = parseArgs(process.argv.slice(2));

  if (options.help) {
    showUsage();
    return;
  }

  if (options.configPath) {
    return runFromConfig(options);
  }

  const prompted = await promptForInputs();
  if (!prompted) return;

  const generated = await generateAppleClientSecret(prompted.environment, prompted.app, prompted.config);
  if (!generated) return;

  const { encryptedToken, secretName, secretKey } = generated;
  await updateSecretValue(secretName, secretKey, encryptedToken);
  await listSecretVersionsBestEffort(secretName);

  return generated;
}

// Run the function
main()
  .then(result => {
    if (Array.isArray(result)) {
      if (result.length > 0) {
        console.log('\n🎉 Process completed successfully!');
      }
    } else if (result) {
      console.log('\n🎉 Process completed successfully!');
      console.log('📋 Summary:', {
        environment: result.environment,
        app: result.app,
        secretName: result.secretName,
        secretKey: result.secretKey,
        kmsAlias: result.kmsAlias
      });
    }
  })
  .catch(error => {
    console.error('❌ Error:', error.message);
    process.exit(1);
  });
