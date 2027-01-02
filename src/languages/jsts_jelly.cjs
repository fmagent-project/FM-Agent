const fs = require('node:fs');
const path = require('node:path');
const {createRequire} = require('node:module');
const {spawnSync} = require('node:child_process');

function parseSource(parser, source, file) {
  const options = {
    sourceFilename: file,
    sourceType: 'unambiguous',
    allowImportExportEverywhere: true,
    allowAwaitOutsideFunction: true,
    allowReturnOutsideFunction: true,
    allowSuperOutsideMethod: true,
    allowUndeclaredExports: true,
    errorRecovery: true,
    attachComment: false,
    createParenthesizedExpressions: true,
    plugins: ['typescript', 'exportDefaultFrom', ['decorators', {decoratorsBeforeExport: false}]],
  };
  try {
    return parser.parse(source, options);
  } catch {
    options.plugins.push('jsx');
    if (file.endsWith('.jsx') || file.endsWith('.js')) {
      options.plugins.splice(options.plugins.indexOf('typescript'), 1);
      options.plugins.push('flow');
    }
    return parser.parse(source, options);
  }
}

function installModels(dependencies) {
  const visitor = dependencies('./analysis/astvisitor');
  const patching = dependencies('./patching/patchthis');
  const {FunctionToken, AccessPathToken} = dependencies('./analysis/tokens');
  const {isObjectPropertyVarObj} = dependencies('./analysis/constraintvars');
  const {TokenListener} = dependencies('./analysis/listeners');
  const {ecmascriptModels} = dependencies('./natives/ecmascript');
  const {returnArgument} = dependencies('./natives/nativehelpers');
  const {isExpression} = dependencies('@babel/types');
  const helpers = dependencies('./misc/asthelpers');
  const {resolveModule} = dependencies('./misc/files');
  const traverse = dependencies('@babel/traverse').default;
  const parser = dependencies('@babel/parser');
  const knownKeys = new WeakMap();
  const exports = new Map();
  const getProperty = helpers.getProperty;
  helpers.getProperty = node => knownKeys.has(node) ? knownKeys.get(node) : getProperty(node);
  function importedKey(property, op) {
    if (!property.isIdentifier()) return;
    const binding = property.scope.getBinding(property.node.name);
    if (!binding?.constant || !binding.path.isImportSpecifier()) return;
    const declaration = binding.path.parentPath.node;
    if (!declaration.source.value.startsWith('.')) return;
    let file;
    try {
      file = resolveModule('module', declaration.source.value, op.moduleInfo.getPath(), op.solver.globalState);
    } catch { return; }
    if (!file || !op.solver.globalState.entryFiles.has(file) || file.endsWith('.d.ts')) return;
    if (!exports.has(file)) {
      const tree = parseSource(parser, fs.readFileSync(file, 'utf8'), file);
      const values = new Map();
      for (const statement of tree.program.body) {
        const declaration = statement.type === 'ExportNamedDeclaration' && statement.declaration;
        if (declaration?.type !== 'VariableDeclaration' || declaration.kind !== 'const') continue;
        for (const {id, init} of declaration.declarations) {
          if (id.type === 'Identifier' && init?.type === 'StringLiteral') values.set(id.name, init.value);
        }
      }
      exports.set(file, values);
    }
    const imported = binding.path.node.imported;
    return exports.get(file).get(imported.name ?? imported.value);
  }
  const objectMethods = ecmascriptModels.classes.find(model => model.name === 'Object').staticMethods;
  for (const model of objectMethods) {
    if (!['freeze', 'seal', 'preventExtensions', 'setPrototypeOf'].includes(model.name)) continue;
    const invoke = model.invoke;
    model.invoke = parameters => {
      if (invoke) invoke(parameters);
      if (parameters.callArgs.length) returnArgument(parameters.callArgs[0], parameters);
    };
  }
  const first = Math.max(...Object.values(TokenListener).filter(value => typeof value === 'number')) + 1;
  const states = new WeakMap();
  function state(solver) {
    if (!states.has(solver)) states.set(solver, {exported: new Set(), methods: new Map()});
    return states.get(solver);
  }
  function method(solver, object, target) {
    if (!(target instanceof FunctionToken) || target.fun.type === 'ArrowFunctionExpression') return;
    const methods = state(solver).methods;
    if (!methods.has(target.fun)) methods.set(target.fun, new Set());
    methods.get(target.fun).add(object);
  }
  const visit = visitor.visit;
  visitor.visit = (ast, op) => {
    const recordKey = property => {
      if (!property.node.computed || helpers.getProperty(property.node) !== undefined) return;
      const expression = property.get('property');
      const value = helpers.getConstantString(expression) ?? importedKey(expression, op);
      if (value !== undefined) knownKeys.set(property.node, value);
    };
    traverse(ast, {MemberExpression: recordKey, OptionalMemberExpression: recordKey});
    visit(ast, op);
    const solver = op.solver;
    const vp = solver.varProducer;
    function exported(object) {
      if (!isObjectPropertyVarObj(object)) return;
      state(solver).exported.add(object);
      solver.addForAllObjectPropertiesConstraint(object, first + 1, ast.program, property => {
        if (property === 'prototype' || property === 'constructor') return;
        for (const accessor of ['normal', 'get', 'set']) {
          solver.addForAllTokensConstraint(vp.objPropVar(object, property, accessor), first + 2,
            {n: ast.program, t: object, s: `${accessor}:${property}`}, target => method(solver, object, target));
        }
      });
    }
    exported(op.exportsObjectToken);
    solver.addForAllTokensConstraint(vp.objPropVar(op.moduleSpecialNatives.module, 'exports'), first,
      ast.program, exported);
  };
  const defineProperty = objectMethods.find(model => model.name === 'defineProperty');
  const invoke = defineProperty.invoke;
  defineProperty.invoke = parameters => {
    invoke(parameters);
    const {solver, op, path: callPath, callArgs} = parameters;
    if (callArgs.length < 3 || !isExpression(callArgs[0]) || !isExpression(callArgs[2])) return;
    const vp = solver.varProducer;
    for (const accessor of ['get', 'set']) {
      const variable = vp.intermediateVar(callPath.node, `entry:${accessor}`);
      op.readProperty(op.expVar(callArgs[2], callPath), accessor, variable,
        callPath.node, solver.globalState.getEnclosingFunctionOrModule(callPath));
      solver.addForAllTokensConstraint(op.expVar(callArgs[0], callPath), first + 3,
        {n: callPath.node, s: accessor}, object => {
          if (!isObjectPropertyVarObj(object)) return;
          solver.addForAllTokensConstraint(variable, first + 4,
            {n: callPath.node, t: object, s: accessor}, target => method(solver, object, target));
        });
    }
  };
  const patchThis = patching.patchThis;
  patching.patchThis = solver => {
    const {exported, methods} = state(solver);
    for (const [fun, objects] of methods) {
      const variable = solver.varProducer.thisVar(fun);
      const tokens = solver.fragmentState.getTokens(solver.fragmentState.getRepresentative(variable));
      if ([...tokens].some(token => !(token instanceof AccessPathToken))) continue;
      for (const object of objects) if (exported.has(object)) solver.addTokenConstraint(object, variable);
    }
    patchThis(solver);
  };
}

if (process.argv[2] === '--analyze') {
  const cli = fs.realpathSync(process.argv[3]);
  installModels(createRequire(cli));
  process.argv = [process.execPath, cli, ...process.argv.slice(4)];
  require(cli);
} else {
  run();
}

function run() {
const [, , executable, root, manifest, work] = process.argv;
const cli = fs.realpathSync(executable);
const dependencies = createRequire(cli);
const version = JSON.parse(fs.readFileSync(path.join(path.dirname(cli), '..', 'package.json'), 'utf8')).version;
if (version !== '0.13.0') throw new Error(`Expected Jelly 0.13.0, found ${version}`);
const parser = dependencies('@babel/parser');
const files = JSON.parse(fs.readFileSync(manifest, 'utf8'));
const graphFile = path.join(work, 'graph.json');
const result = spawnSync(process.execPath, [__filename, '--analyze', cli, '--basedir', root, '--ignore-dependencies',
  '--no-callgraph-external', '--obj-spread', '--proto', '--ignore-unresolved',
  '--timeout', '180', '--no-print-progress', '--diagnostics-json', path.join(work, 'diagnostics.json'),
  '-j', graphFile, ...files.map(file => path.join(root, file))], {cwd: root, stdio: 'inherit'});
if (result.error) throw result.error;
if (result.status !== 0) process.exit(result.status || 1);
const graph = JSON.parse(fs.readFileSync(graphFile, 'utf8'));
const locations = new Map();
const functions = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression',
  'ClassMethod', 'ClassPrivateMethod', 'ObjectMethod']);
for (const file of files) {
  const source = fs.readFileSync(path.join(root, file), 'utf8');
  const tree = parseSource(parser, source, file);
  const key = node => JSON.stringify([file, node.loc.start.line, node.loc.start.column,
    node.loc.end.line, node.loc.end.column]);
  function visit(node, parent) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) return node.forEach(child => visit(child, parent));
    if (node.type === 'Program') locations.set(key(node), [file, null, null]);
    if (functions.has(node.type)) {
      const endpoint = [file, node.loc.start.line, node.loc.start.column];
      if (node.type === 'ArrowFunctionExpression' || (node.type === 'FunctionExpression' && !node.id)) {
        const container = parent && ['ClassProperty', 'ClassPrivateProperty', 'ObjectProperty',
          'VariableDeclarator', 'AssignmentExpression'].includes(parent.type) ? parent : undefined;
        endpoint.push({endLine: node.loc.end.line, endColumn: node.loc.end.column,
          async: Boolean(node.async), signature: source.slice(node.start, node.body.start),
          container: container ? [container.loc.start.line, container.loc.start.column,
            container.loc.end.line, container.loc.end.column] : undefined});
      }
      locations.set(key(node), endpoint);
      if (node.key) locations.set(JSON.stringify([file, node.key.loc.start.line, node.key.loc.start.column,
        node.loc.end.line, node.loc.end.column]), endpoint);
    }
    if (node.type === 'ClassDeclaration' || node.type === 'ClassExpression') {
      const constructor = node.body.body.find(child => child.kind === 'constructor');
      if (constructor) locations.set(key(node), [file, constructor.loc.start.line, constructor.loc.start.column]);
    }
    for (const [name, value] of Object.entries(node)) {
      if (!['loc', 'start', 'end', 'extra', 'comments', 'tokens'].includes(name)) visit(value, node);
    }
  }
  visit(tree.program);
}
const endpoints = {};
for (const [identity, location] of Object.entries(graph.functions)) {
  const [fileIndex, line, column, endLine, endColumn] = location.split(':').map(Number);
  const file = path.relative(root, path.resolve(root, graph.files[fileIndex])).split(path.sep).join('/');
  const endpoint = locations.get(JSON.stringify([file, line, column - 1, endLine, endColumn - 1]));
  if (endpoint) endpoints[identity] = endpoint;
}
fs.writeFileSync(path.join(work, 'endpoints.json'), JSON.stringify(endpoints));
}
