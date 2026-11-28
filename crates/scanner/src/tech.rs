// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Tech detection: port of R1's `detect-tech.ts`.
//!
//! One pass over a handful of well-known files at the project root. The
//! tags gate matchers and scope the prompt's threat highlights.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_core::atomic::atomic_write;
use isonomic_audit_core::paths::DataRoot;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::jre;

/// What a project root was found to use (`data/<projectId>/tech.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedTech {
    /// Lowercase short names, sorted: "nextjs", "django", "rails", ...
    pub tags: Vec<String>,
    /// Root-relative sentinel files that exist, sorted.
    pub sentinels: Vec<String>,
    pub detected_at: String,
    pub root_path: String,
}

impl DetectedTech {
    pub fn has(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }
}

const COMMON_SENTINELS: &[&str] = &[
    "package.json",
    "composer.json",
    "artisan",
    "pyproject.toml",
    "requirements.txt",
    "setup.py",
    "manage.py",
    "Pipfile",
    "Gemfile",
    "Gemfile.lock",
    "config/routes.rb",
    "bin/rails",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
    "mix.exs",
    "rebar.config",
    "shard.yml",
    "project.clj",
    "deps.edn",
    "Package.swift",
    "Info.plist",
    "pubspec.yaml",
    "sfdx-project.json",
    "AndroidManifest.xml",
    "serverless.yml",
    "serverless.yaml",
    "template.yaml",
    "template.yml",
    "samconfig.toml",
    "host.json",
    "cloudbuild.yaml",
    "cloudbuild.yml",
    "build.gradle",
    "build.gradle.kts",
    "global.json",
    "Dockerfile",
    "wrangler.toml",
    "wrangler.jsonc",
    "deno.json",
    "deno.jsonc",
    "deno.lock",
    "bun.lockb",
    "bun.lock",
    "next.config.js",
    "next.config.ts",
    "next.config.mjs",
    "wp-config.php",
    // Isonomic addition (spec 5.10).
    "foundry.toml",
    "remappings.txt",
];

/// Root-relative reads, cached per detection pass.
struct Root {
    path: PathBuf,
    cache: HashMap<String, Option<String>>,
}

impl Root {
    /// The file's text, or `None` when missing or unreadable.
    fn read(&mut self, rel: &str) -> Option<String> {
        if let Some(v) = self.cache.get(rel) {
            return v.clone();
        }
        let v =
            fs::read(self.path.join(rel)).ok().map(|b| String::from_utf8_lossy(&b).into_owned());
        self.cache.insert(rel.to_owned(), v.clone());
        v
    }

    /// The file's text when it is non-empty: JavaScript's truthiness of
    /// `readSafe(...)`.
    fn read_truthy(&mut self, rel: &str) -> Option<String> {
        self.read(rel).filter(|s| !s.is_empty())
    }

    fn exists(&self, rel: &str) -> bool {
        self.path.join(rel).exists()
    }

    fn list(&self, rel: &str) -> Vec<String> {
        fs::read_dir(self.path.join(rel))
            .map(|it| {
                it.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// `{...a, ...b}` over the object-valued keys of a parsed manifest.
fn dep_keys(parsed: &Map<String, Value>, fields: &[&str]) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for f in fields {
        if let Some(Value::Object(m)) = parsed.get(*f) {
            for k in m.keys() {
                if !keys.contains(k) {
                    keys.push(k.clone());
                }
            }
        }
    }
    keys
}

/// The manifest as a JSON object. `Err` when JavaScript's `parsed.x`
/// would throw (the document is `null`), which drops the detector.
fn parse_manifest(text: &str) -> Result<Option<Map<String, Value>>, ()> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(m)) => Ok(Some(m)),
        Ok(Value::Null) => Err(()),
        Ok(_) => Ok(Some(Map::new())),
        Err(_) => Ok(None),
    }
}

fn node(r: &mut Root) -> Vec<&'static str> {
    let Some(pkg) = r.read_truthy("package.json") else { return vec![] };
    let mut tags = vec!["node"];
    let parsed = match parse_manifest(&pkg) {
        Ok(Some(p)) => p,
        Ok(None) => return tags,
        Err(()) => return vec![],
    };
    let keys = dep_keys(&parsed, &["dependencies", "devDependencies", "peerDependencies"]);
    let has = |n: &str| keys.iter().any(|k| k == n);
    let starts = |p: &str| keys.iter().any(|k| k.starts_with(p));
    let checks: [(bool, &'static str); 21] = [
        (has("next"), "nextjs"),
        (has("react") || has("react-dom"), "react"),
        (has("express"), "express"),
        (has("fastify"), "fastify"),
        (starts("@nestjs/"), "nestjs"),
        (has("hono"), "hono"),
        (has("koa") || has("@koa/router"), "koa"),
        (has("@hapi/hapi"), "hapi"),
        (has("@remix-run/server-runtime") || has("@remix-run/node"), "remix"),
        (has("@sveltejs/kit"), "sveltekit"),
        (has("nuxt") || has("nuxt3") || has("h3"), "nuxt"),
        (has("astro"), "astro"),
        (has("@solidjs/start"), "solidstart"),
        (has("@trpc/server"), "trpc"),
        (has("@modelcontextprotocol/sdk"), "mcp"),
        (has("@connectrpc/connect"), "connectrpc"),
        (has("graphql") || has("apollo-server") || starts("@apollo/"), "graphql"),
        (has("socket.io"), "socketio"),
        (has("bullmq"), "bullmq"),
        (has("drizzle-orm"), "drizzle"),
        (has("@prisma/client") || has("prisma"), "prisma"),
    ];
    tags.extend(checks.iter().filter(|(c, _)| *c).map(|(_, t)| *t));
    tags
}

fn runtimes(r: &mut Root) -> Vec<&'static str> {
    let mut tags = vec![];
    if r.exists("bun.lockb") || r.exists("bun.lock") {
        tags.push("bun");
    }
    if r.exists("deno.json") || r.exists("deno.jsonc") || r.exists("deno.lock") {
        tags.push("deno");
    }
    if r.exists("wrangler.toml") || r.exists("wrangler.jsonc") {
        tags.push("workers");
    }
    tags
}

fn php(r: &mut Root) -> Vec<&'static str> {
    if !r.exists("composer.json") {
        return vec![];
    }
    let mut tags = vec!["php"];
    let Some(composer) = r.read_truthy("composer.json") else { return tags };
    let parsed = match parse_manifest(&composer) {
        Ok(Some(p)) => p,
        Ok(None) => return tags,
        Err(()) => return vec![],
    };
    let keys = dep_keys(&parsed, &["require", "require-dev"]);
    let starts = |p: &str| keys.iter().any(|k| k.starts_with(p));
    let has = |n: &str| keys.iter().any(|k| k == n);
    if starts("laravel/") || r.exists("artisan") {
        tags.push("laravel");
    }
    if starts("symfony/") {
        tags.push("symfony");
    }
    if has("slim/slim") {
        tags.push("slim");
    }
    if keys.iter().any(|k| k == "yiisoft/yii2" || k.starts_with("yiisoft/")) {
        tags.push("yii");
    }
    if has("cakephp/cakephp") {
        tags.push("cakephp");
    }
    if has("codeigniter4/framework") {
        tags.push("codeigniter");
    }
    if r.exists("wp-config.php") || starts("wordpress/") {
        tags.push("wordpress");
    }
    if starts("drupal/") {
        tags.push("drupal");
    }
    if starts("magento/") {
        tags.push("magento");
    }
    tags
}

fn python(r: &mut Root) -> Vec<&'static str> {
    let pyproject = r.read_truthy("pyproject.toml");
    let requirements = r.read_truthy("requirements.txt");
    let setup = r.read_truthy("setup.py");
    let any = pyproject.is_some()
        || requirements.is_some()
        || setup.is_some()
        || r.exists("manage.py")
        || r.exists("Pipfile");
    if !any {
        return vec![];
    }
    let mut tags = vec!["python"];
    let hay =
        [pyproject, requirements, setup].map(Option::unwrap_or_default).join("\n").to_lowercase();
    let checks: [(bool, &'static str); 12] = [
        (r.exists("manage.py") || jre!(r"\bdjango\b").is_match(&hay), "django"),
        (jre!(r"\bdjangorestframework\b|\brest_framework\b").is_match(&hay), "djangorestframework"),
        (jre!(r"\bflask\b").is_match(&hay), "flask"),
        (jre!(r"\bfastapi\b").is_match(&hay), "fastapi"),
        (jre!(r"\bstarlette\b").is_match(&hay), "starlette"),
        (jre!(r"\baiohttp\b").is_match(&hay), "aiohttp"),
        (jre!(r"\btornado\b").is_match(&hay), "tornado"),
        (jre!(r"\bsanic\b").is_match(&hay), "sanic"),
        (jre!(r"\bbottle\b").is_match(&hay), "bottle"),
        (jre!(r"\bfalcon\b").is_match(&hay), "falcon"),
        (jre!(r"\bcelery\b").is_match(&hay), "celery"),
        (jre!(r"\bairflow\b|\bapache-airflow\b").is_match(&hay), "airflow"),
    ];
    tags.extend(checks.iter().filter(|(c, _)| *c).map(|(_, t)| *t));
    tags
}

fn ruby(r: &mut Root) -> Vec<&'static str> {
    let gemfile = r.read_truthy("Gemfile");
    if gemfile.is_none() && !r.exists("Gemfile.lock") {
        return vec![];
    }
    let mut tags = vec!["ruby"];
    let lock = r.read_truthy("Gemfile.lock");
    let hay =
        format!("{}\n{}", gemfile.unwrap_or_default(), lock.unwrap_or_default()).to_lowercase();
    if jre!(r#"[\s'"]rails[\s'"]"#).is_match(&hay)
        || r.exists("config/routes.rb")
        || r.exists("bin/rails")
    {
        tags.push("rails");
    }
    for (re, tag) in [
        (jre!(r"\bsinatra\b"), "sinatra"),
        (jre!(r"\bgrape\b"), "grape"),
        (jre!(r"\bhanami\b"), "hanami"),
        (jre!(r"\broda\b"), "roda"),
    ] {
        if re.is_match(&hay) {
            tags.push(tag);
        }
    }
    tags
}

fn go(r: &mut Root) -> Vec<&'static str> {
    let Some(gomod) = r.read_truthy("go.mod") else { return vec![] };
    let lower = gomod.to_lowercase();
    let mut tags = vec!["go"];
    for (re, tag) in [
        (jre!(r"github\.com\/gin-gonic\/gin\b"), "gin"),
        (jre!(r"github\.com\/labstack\/echo\b"), "echo"),
        (jre!(r"github\.com\/gofiber\/fiber\b"), "fiber"),
        (jre!(r"github\.com\/go-chi\/chi\b"), "chi"),
        (jre!(r"github\.com\/gorilla\/mux\b"), "gorilla"),
        (jre!(r"github\.com\/gobuffalo\/buffalo\b"), "buffalo"),
        (jre!(r"google\.golang\.org\/grpc\b"), "grpc"),
        (jre!(r"connectrpc\.com\/connect\b"), "connectrpc"),
        (jre!(r"github\.com\/spf13\/cobra\b"), "cobra"),
    ] {
        if re.is_match(&lower) {
            tags.push(tag);
        }
    }
    tags
}

fn rust(r: &mut Root) -> Vec<&'static str> {
    let Some(cargo) = r.read_truthy("Cargo.toml") else { return vec![] };
    let lower = cargo.to_lowercase();
    let mut tags = vec!["rust"];
    for (re, tag) in [
        (jre!(r"\bactix-web\b"), "actix"),
        (jre!(r"\baxum\b"), "axum"),
        (jre!(r"\brocket\b"), "rocket"),
        (jre!(r"\bwarp\b"), "warp"),
        (jre!(r"\btide\b"), "tide"),
        (jre!(r"\bpoem\b"), "poem"),
        (jre!(r"\btonic\b"), "tonic"),
        (jre!(r"\blambda_runtime\b"), "lambda-rs"),
        // Isonomic change: the desktop UI framework (prompt highlight).
        (jre!(r"\bgpui\b"), "gpui"),
    ] {
        if re.is_match(&lower) {
            tags.push(tag);
        }
    }
    tags
}

fn jvm(r: &mut Root) -> Vec<&'static str> {
    let files = ["pom.xml", "build.gradle", "build.gradle.kts"].map(|f| r.read_truthy(f));
    if files.iter().all(Option::is_none) {
        return vec![];
    }
    let hay = files.map(Option::unwrap_or_default).join("\n").to_lowercase();
    let mut tags = vec!["jvm"];
    for (re, tag) in [
        (jre!(r"\borg\.springframework\b|\bspring-boot\b"), "spring"),
        (jre!(r"\bktor\b"), "ktor"),
        (jre!(r"\bmicronaut\b"), "micronaut"),
        (jre!(r"\bjavax\.ws\.rs\b|\bjakarta\.ws\.rs\b"), "jaxrs"),
    ] {
        if re.is_match(&hay) {
            tags.push(tag);
        }
    }
    tags
}

fn dotnet(r: &mut Root) -> Vec<&'static str> {
    if !r.list(".").iter().any(|f| f.ends_with(".csproj")) && !r.exists("global.json") {
        return vec![];
    }
    vec!["dotnet"]
}

fn elixir(r: &mut Root) -> Vec<&'static str> {
    let Some(mix) = r.read_truthy("mix.exs") else { return vec![] };
    let mut tags = vec!["elixir"];
    if jre!(r#":phoenix\b|"phoenix"|phoenix,"#).is_match(&mix.to_lowercase()) {
        tags.push("phoenix");
    }
    tags
}

fn erlang(r: &mut Root) -> Vec<&'static str> {
    let rebar = r.read_truthy("rebar.config");
    if rebar.is_none() && !r.list("src").iter().any(|f| f.ends_with(".erl")) {
        return vec![];
    }
    let mut tags = vec!["erlang"];
    if jre!(r"\bcowboy\b").is_match(&rebar.unwrap_or_default().to_lowercase()) {
        tags.push("cowboy");
    }
    tags
}

fn crystal(r: &mut Root) -> Vec<&'static str> {
    let Some(shard) = r.read_truthy("shard.yml") else { return vec![] };
    let mut tags = vec!["crystal"];
    if jre!(r"\bkemal\b", "i").is_match(&shard) {
        tags.push("kemal");
    }
    tags
}

fn clojure(r: &mut Root) -> Vec<&'static str> {
    if r.read_truthy("project.clj").is_none() && r.read_truthy("deps.edn").is_none() {
        return vec![];
    }
    vec!["clojure"]
}

fn swift(r: &mut Root) -> Vec<&'static str> {
    let pkg = r.read_truthy("Package.swift");
    let xcode =
        r.list(".").iter().any(|f| f.ends_with(".xcodeproj") || f.ends_with(".xcworkspace"));
    let plist = r.exists("Info.plist");
    if pkg.is_none() && !xcode && !plist {
        return vec![];
    }
    let mut tags = vec!["swift"];
    if xcode || plist {
        tags.push("ios");
    }
    if pkg.is_some_and(|p| jre!(r"\bvapor\b", "i").is_match(&p)) {
        tags.push("vapor");
    }
    tags
}

fn dart(r: &mut Root) -> Vec<&'static str> {
    let Some(pubspec) = r.read_truthy("pubspec.yaml") else { return vec![] };
    let mut tags = vec!["dart"];
    if jre!(r"^\s*flutter\s*:\s*$", "m").is_match(&pubspec)
        || jre!(r"\bsdk:\s*flutter\b").is_match(&pubspec)
    {
        tags.push("flutter");
    }
    if jre!(r"\bshelf\s*:", "i").is_match(&pubspec)
        || jre!(r"\bshelf_router\s*:", "i").is_match(&pubspec)
    {
        tags.push("shelf");
    }
    tags
}

fn apex(r: &mut Root) -> Vec<&'static str> {
    if r.exists("sfdx-project.json") || r.exists("force-app") {
        vec!["apex", "salesforce"]
    } else {
        vec![]
    }
}

fn android(r: &mut Root) -> Vec<&'static str> {
    let manifest = "AndroidManifest.xml".to_string();
    if r.exists("AndroidManifest.xml")
        || r.list("app").contains(&manifest)
        || r.list("app/src/main").contains(&manifest)
    {
        vec!["android"]
    } else {
        vec![]
    }
}

fn aws_lambda(r: &mut Root) -> Vec<&'static str> {
    // JavaScript's `a ?? b` keeps an empty first file, which is then falsy.
    let serverless = r.read("serverless.yml").or_else(|| r.read("serverless.yaml"));
    let sam = r.read("template.yaml").or_else(|| r.read("template.yml"));
    let serverless = serverless.is_some_and(|s| !s.is_empty());
    let sam = sam.is_some_and(|s| {
        !s.is_empty() && jre!(r"AWS::Serverless::Function|aws::lambda::function", "i").is_match(&s)
    });
    if serverless || sam || r.exists("samconfig.toml") { vec!["aws-lambda"] } else { vec![] }
}

fn gcp(r: &mut Root) -> Vec<&'static str> {
    let cloudbuild = r.exists("cloudbuild.yaml") || r.exists("cloudbuild.yml");
    let pkg = r
        .read_truthy("package.json")
        .is_some_and(|p| jre!(r"@google-cloud\/functions-framework").is_match(&p));
    let reqs = r
        .read_truthy("requirements.txt")
        .is_some_and(|p| jre!(r"\bfunctions-framework\b").is_match(&p));
    if cloudbuild || pkg || reqs { vec!["gcp-cloud-functions"] } else { vec![] }
}

fn azure(r: &mut Root) -> Vec<&'static str> {
    if r.exists("host.json") { vec!["azure-functions"] } else { vec![] }
}

fn infra(r: &mut Root) -> Vec<&'static str> {
    let mut tags = vec![];
    let top = r.list(".");
    if r.exists("Dockerfile") || top.iter().any(|f| f == "Dockerfile") {
        tags.push("docker");
    }
    if r.exists("terraform") || top.iter().any(|f| f.ends_with(".tf")) {
        tags.push("terraform");
    }
    if r.exists(".github/workflows") {
        tags.push("github-actions");
    }
    tags
}

/// Isonomic addition (spec 5.10): `solidity` and `rust-chain`.
fn chain(r: &mut Root) -> Vec<&'static str> {
    crate::chain_tech::tags(&r.path)
}

type Detector = fn(&mut Root) -> Vec<&'static str>;

const DETECTORS: &[Detector] = &[
    node, runtimes, php, python, ruby, go, rust, jvm, dotnet, elixir, erlang, crystal, clojure,
    swift, dart, apex, android, aws_lambda, gcp, azure, infra, chain,
];

/// Inspects `root` once and collects its tags. Pure; see [`write_tech_json`].
pub fn detect_tech(root: &Path, detected_at: &str) -> DetectedTech {
    let abs = std::path::absolute(root).unwrap_or_else(|_| root.to_owned());
    let mut r = Root { path: abs.clone(), cache: HashMap::new() };
    let sentinels: BTreeSet<String> =
        COMMON_SENTINELS.iter().filter(|s| r.exists(s)).map(|s| (*s).to_owned()).collect();
    let mut tags = BTreeSet::new();
    for det in DETECTORS {
        tags.extend(det(&mut r).into_iter().map(str::to_owned));
    }
    DetectedTech {
        tags: tags.into_iter().collect(),
        sentinels: sentinels.into_iter().collect(),
        detected_at: detected_at.to_owned(),
        root_path: abs.display().to_string(),
    }
}

/// Writes `data/<projectId>/tech.json` as R1 does (two-space JSON and a
/// trailing newline).
pub fn write_tech_json(
    data: &DataRoot,
    project_id: &str,
    tech: &DetectedTech,
) -> std::io::Result<PathBuf> {
    let dir = data.data_dir(project_id).map_err(std::io::Error::other)?;
    fs::create_dir_all(&dir)?;
    let path = dir.join("tech.json");
    let mut text = serde_json::to_string_pretty(tech).map_err(std::io::Error::other)?;
    text.push('\n');
    atomic_write(&path, text.as_bytes(), None)?;
    Ok(path)
}

/// Reads `tech.json`; `None` means detection has not run yet.
pub fn read_tech_json(data: &DataRoot, project_id: &str) -> Option<DetectedTech> {
    let path = data.data_dir(project_id).ok()?.join("tech.json");
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}
