/**
 * ============================================================================
 * مواصفات التصميم المعماري لتحسين استهلاك قاعدة البيانات وضمان الترشيد
 * Database Optimization & Architecture Guidelines
 * ============================================================================
 * الهدف: منع الاستنزاف المفرط للقراءات السحابية (Row Reads Exhaustion) وضمان بقاء
 *       التطبيق ضمن الحدود المجانية المستقرة لقواعد البيانات السحابية (مثل Turso).
 * 
 * 1. تصميم مخطط قاعدة البيانات (Schema & Indexing Architecture):
 *    - الفهارس الإلزامية (Mandatory Indexing) على أعمدة WHERE و ORDER BY و JOIN.
 *    - منع المسح الكامل للجداول (No Full Table Scans) عبر الفهارس المخصصة.
 * 
 * 2. معمارية طبقة التخزين المؤقت (In-Memory Cache-Aside Pattern):
 *    - عزل الاستدعاء المباشر وفحص In-Memory Cache أولاً (0 قراءات سحابية عند Cache Hit).
 *    - تعيين وقت انتهاء صلاحية محدد (TTL) يتناسب مع كل نوع بيانات مع تفريغ ذكي.
 * 
 * 3. هيكلة الاستعلامات وضوابط الجلب (Query Optimization & Governance):
 *    - حظر الجلب العشوائي ومنع استخدام SELECT * نهائياً، وتحديد الحقول المطلوبة فقط.
 *    - تقييد النتائج والصفحات باستخدام LIMIT والتجميع المباشر عبر محرك SQL.
 * 
 * 4. سياسة الاتصال والمزامنة (Event-Driven vs. Polling Control):
 *    - منع الفحص الحلقي السريع (No Rapid Polling) واستبداله بـ Debounce والأحداث.
 *    - إلغاء الاستعلامات المتكررة غير الضرورية في دوال القراءة.
 * 
 * 5. التحديث المتفائل ومزامنة الحالة (Optimistic Updates & Local Mutation):
 *    - منع إعادة القراءة بعد الكتابة، وتحديث الذاكرة والكاش محلياً فور الإضافة/التعديل.
 * ============================================================================
 */

import type { IncomingMessage, ServerResponse } from "http";
import { createClient } from "@libsql/client";
import { db, resetDb } from "./lib/db.js";
import fs from "fs";
import path from "path";
import dns from "dns/promises";
import net from "net";

let isInitialized = false;

// تنظيف والتحقق من روابط اللوجوهات (السماح بروابط http/https فقط لمنع أي حقن غير آمن)
function sanitizeLogoUrl(raw: any): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
    return trimmed;
  } catch {
    return '';
  }
}

// التحقق من عناوين IP الخاصة/الداخلية لحماية الطلبات الخارجية على الخادم
function isPrivateOrReservedIp(ipRaw: string): boolean {
  const ip = ipRaw.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && parts[2] === 0) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true;
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) return true;
    if (ip.startsWith('ff')) return true;
    if (ip.startsWith('::ffff:')) {
      const mapped = ip.slice(7);
      if (net.isIPv4(mapped)) return isPrivateOrReservedIp(mapped);
    }
    return false;
  }
  return false;
}

function isBlockedHostname(hostnameRaw: string): boolean {
  const host = hostnameRaw.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal' ||
    host === 'metadata'
  ) {
    return true;
  }
  if (net.isIP(host)) {
    return isPrivateOrReservedIp(host);
  }
  return false;
}


// التحقق الآمن من رابط قاعدة بيانات Turso الخارجية لمنع الوصول للملفات المحلية أو الشبكات الداخلية
async function assertSafeTursoUrl(rawUrl: any): Promise<{ valid: boolean; url: string; error?: string }> {
  if (typeof rawUrl !== 'string') {
    return { valid: false, url: '', error: 'يرجى إدخال رابط قاعدة بيانات Turso (مثال: libsql://your-db.turso.io)' };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, url: '', error: 'يرجى إدخال رابط قاعدة بيانات Turso' };
  }
  if (trimmed.length > 2048) {
    return { valid: false, url: '', error: 'رابط قاعدة البيانات طويل جداً وغير صالح' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, url: '', error: 'صيغة رابط قاعدة بيانات Turso غير صحيحة' };
  }
  if (parsed.protocol !== 'libsql:' && parsed.protocol !== 'https:') {
    return { valid: false, url: '', error: 'يُسمح فقط بروابط Turso السحابية التي تبدأ بـ libsql:// أو https://' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, url: '', error: 'يرجى عدم تضمين بيانات دخول داخل الرابط؛ استخدم حقل رمز المصادقة (Auth Token)' };
  }
  const host = parsed.hostname.toLowerCase();
  if (isBlockedHostname(host) || !host.endsWith('.turso.io')) {
    return { valid: false, url: '', error: 'يجب أن يكون نطاق قاعدة البيانات تابعاً لخدمة Turso السحابية (*.turso.io)' };
  }
  try {
    const lookups = await dns.lookup(host, { all: true });
    if (!lookups || lookups.length === 0) {
      return { valid: false, url: '', error: 'تعذر العثور على خادم قاعدة بيانات Turso المدخل' };
    }
    for (const entry of lookups) {
      if (isPrivateOrReservedIp(entry.address)) {
        return { valid: false, url: '', error: 'عنوان الخادم المحلول غير مسموح به للاتصال الخارجي' };
      }
    }
  } catch {
    return { valid: false, url: '', error: 'تعذر الوصول إلى خادم قاعدة بيانات Turso. تحقق من صحة الرابط.' };
  }
  return { valid: true, url: trimmed };
}

// تنظيف خريطة مؤشرات قاعدة الكل أو لا شيء (All-or-None)
function sanitizeAllOrNoneMap(raw: any): Record<string, boolean> {
  const clean: Record<string, boolean> = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return clean;
  for (const [k, v] of Object.entries(raw)) {
    const key = String(k || '').trim();
    if (key && Boolean(v)) {
      clean[key] = true;
    }
  }
  return clean;
}

function isIndicatorAllOrNone(settings: any, indicatorName: any): boolean {
  const key = String(indicatorName || '').trim();
  if (!key || !settings || !settings.indicator_all_or_none) return false;
  return Boolean(settings.indicator_all_or_none[key]);
}

// الإعدادات الافتراضية لمركز جديد (بدون كلمات مرور أو صلاحيات مستخدمين)
function getDefaultCenterSettingsEntries(centerName: string): Array<[string, string]> {
  return [
    ['hospital_name', centerName],
    ['header_logo_right', ''],
    ['header_logo_left', ''],
    ['inspectors', JSON.stringify(['د. محمد', 'مس سارة'])],
    ['departments', JSON.stringify(['طوارئ', 'عناية مركزة', 'حضانات', 'عمليات', 'داخلي'])],
    ['categories', JSON.stringify(['أطباء', 'تمريض', 'عمال', 'فنيين'])],
    ['indicators', JSON.stringify([
      {
        indicator: 'نظافة الأيدي',
        procedure: 'غسل الأيدي وتطهيرها',
        question: 'هل قام بغسل الأيدي (اللحظة 1)؟',
        note: 'لم يلتزم قبل لمس المريض',
        cats: ['أطباء', 'تمريض'],
        depts: []
      },
      {
        indicator: 'الواقيات الشخصية',
        procedure: 'ارتداء القفازات الواقية',
        question: 'هل يرتدي القفازات عند اللزوم؟',
        note: 'لم يرتدي القفازات',
        cats: ['تمريض', 'عمال'],
        depts: []
      }
    ])],
    ['indicator_targets', JSON.stringify({})],
    ['indicator_all_or_none', JSON.stringify({})]
  ];
}

const EXCLUDED_SETTING_KEYS = new Set([
  'migrated_from_kpis',
  'migrated_to_centers',
  'admin_password',
  'manager_password',
  'user_password'
]);

function isExcludedSettingKey(key: string): boolean {
  const k = String(key || '').trim();
  if (!k) return true;
  return EXCLUDED_SETTING_KEYS.has(k) || k.toLowerCase().startsWith('mizan_');
}

async function seedCenterSettings(centerId: number, centerName: string, copyFromCenterId?: number | null) {
  if (copyFromCenterId && Number.isInteger(copyFromCenterId) && copyFromCenterId > 0) {
    const src = await db.execute({
      sql: "SELECT key, value FROM center_settings WHERE center_id = ? LIMIT 100",
      args: [copyFromCenterId]
    });
    if (src.rows.length > 0) {
      const skipOnClone = new Set([
        'hospital_name',
        'header_logo_right',
        'header_logo_left'
      ]);
      for (const r of src.rows) {
        const k = String(r.key || '');
        if (isExcludedSettingKey(k) || skipOnClone.has(k)) continue;
        await db.execute({
          sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
          args: [centerId, k, r.value !== null && r.value !== undefined ? String(r.value) : '']
        });
      }
      await db.execute({
        sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
        args: [centerId, 'hospital_name', centerName]
      });
      await db.execute({
        sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
        args: [centerId, 'header_logo_right', '']
      });
      await db.execute({
        sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
        args: [centerId, 'header_logo_left', '']
      });
      return;
    }
  }

  const defaults = getDefaultCenterSettingsEntries(centerName);
  for (const [k, v] of defaults) {
    await db.execute({
      sql: "INSERT OR IGNORE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
      args: [centerId, k, v]
    });
  }
}

// تهيئة قاعدة البيانات والتأكد من وجود الجداول والقيم الافتراضية
async function ensureInitialized(retryCount = 0) {
  if (isInitialized) return;

  try {
    // 1. إنشاء جدول الإعدادات العام (لأعلام الترحيل والتوافق مع النسخ السابقة)
    await db.execute(`
      CREATE TABLE IF NOT EXISTS assessment_settings (
        key TEXT PRIMARY KEY,
        value TEXT
      );
    `);

    // 1b. إنشاء جدول المراكز
    await db.execute(`
      CREATE TABLE IF NOT EXISTS assessment_centers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL
      );
    `);

    // 1c. إنشاء جدول إعدادات كل مركز على حدة
    await db.execute(`
      CREATE TABLE IF NOT EXISTS center_settings (
        center_id INTEGER NOT NULL,
        key TEXT NOT NULL,
        value TEXT,
        PRIMARY KEY (center_id, key)
      );
    `);

    // 2. إنشاء جدول البيانات
    await db.execute(`
      CREATE TABLE IF NOT EXISTS assessment_data (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        center_id INTEGER,
        Date TEXT,
        Month INTEGER,
        Year INTEGER,
        Inspector TEXT,
        Department TEXT,
        Category TEXT,
        Session_Number INTEGER,
        Indicator TEXT,
        Question TEXT,
        Answer TEXT,
        Note TEXT,
        Timestamp TEXT,
        Target_Name TEXT,
        Target_Job_ID TEXT
      );
    `);

    // Ensure Procedure and center_id columns exist in assessment_data
    try {
      await db.execute("ALTER TABLE assessment_data ADD COLUMN Procedure TEXT");
    } catch {
      // Column already exists
    }
    try {
      await db.execute("ALTER TABLE assessment_data ADD COLUMN center_id INTEGER");
    } catch {
      // Column already exists
    }

    // 2b. نقل آمن لمرة واحدة للبيانات القديمة من جداول kpis_* (في Turso أو ملف kpis.db المحلي) دون حذف أو تعديل الجداول القديمة
    try {
      const migFlag = await db.execute({
        sql: "SELECT value FROM assessment_settings WHERE key = ? LIMIT 1",
        args: ['migrated_from_kpis']
      });

      if (migFlag.rows.length === 0) {
        const existingLogosRes = await db.execute(
          "SELECT key, value FROM assessment_settings WHERE key IN ('header_logo_right', 'header_logo_left')"
        );
        const preservedLogos: Record<string, string> = {};
        for (const r of existingLogosRes.rows) {
          const k = String(r.key || '');
          const v = sanitizeLogoUrl(r.value);
          if (k && v) preservedLogos[k] = v;
        }

        const isOnlyDefaultSeedData = async () => {
          const res = await db.execute(`
            SELECT COUNT(*) as total,
                   SUM(CASE WHEN Target_Name IN ('د. كريم أحمد', 'مريم علي', 'د. مصطفى خالد', 'فاطمة محمود', 'حسن عبد الله') AND Date LIKE '2026-%' THEN 1 ELSE 0 END) as seedCount
            FROM assessment_data
          `);
          const total = Number(res.rows[0]?.total || 0);
          const seedCount = Number(res.rows[0]?.seedCount || 0);
          return total === 0 || (total <= 16 && total === seedCount);
        };

        const legacyTablesRes = await db.execute(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('kpis_settings', 'kpis_data')"
        );
        const legacyNames = new Set(legacyTablesRes.rows.map(r => String(r.name)));
        let migratedAny = false;

        if (legacyNames.has('kpis_settings')) {
          const legacySettingsCount = await db.execute("SELECT COUNT(*) as count FROM kpis_settings");
          if (Number(legacySettingsCount.rows[0]?.count || 0) > 0) {
            await db.execute(
              "INSERT OR REPLACE INTO assessment_settings (key, value) SELECT key, value FROM kpis_settings"
            );
            for (const [lk, lv] of Object.entries(preservedLogos)) {
              await db.execute({
                sql: "INSERT OR REPLACE INTO assessment_settings (key, value) VALUES (?, ?)",
                args: [lk, lv]
              });
            }
            migratedAny = true;
          }
        }

        if (legacyNames.has('kpis_data')) {
          const legacyDataCount = await db.execute("SELECT COUNT(*) as count FROM kpis_data");
          if (Number(legacyDataCount.rows[0]?.count || 0) > 0) {
            const colsRes = await db.execute("PRAGMA table_info(kpis_data)");
            const colNames = new Set(colsRes.rows.map(r => String(r.name)));
            const procExpr = colNames.has('Procedure') ? 'Procedure' : "''";
            const targetNameExpr = colNames.has('Target_Name') ? 'Target_Name' : "''";
            const targetJobExpr = colNames.has('Target_Job_ID') ? 'Target_Job_ID' : "''";

            if (await isOnlyDefaultSeedData()) {
              await db.execute("DELETE FROM assessment_data");
            }

            await db.execute(`
              INSERT INTO assessment_data (
                Date, Month, Year, Inspector, Department, Category,
                Session_Number, Indicator, Procedure, Question, Answer, Note, Timestamp,
                Target_Name, Target_Job_ID
              )
              SELECT
                Date, Month, Year, Inspector, Department, Category,
                Session_Number, Indicator, ${procExpr}, Question, Answer, Note, Timestamp,
                ${targetNameExpr}, ${targetJobExpr}
              FROM kpis_data
            `);
            migratedAny = true;
          }
        }

        const rawTursoUrl = process.env.TURSO_DATABASE_URL;
        const isLocalFallback = !rawTursoUrl || rawTursoUrl.trim() === '' || rawTursoUrl === 'undefined';
        if (!migratedAny && isLocalFallback) {
          const legacyDbPath = path.resolve(process.cwd(), "kpis.db");
          if (legacyDbPath.startsWith(process.cwd() + path.sep) && fs.existsSync(legacyDbPath)) {
            const legacyClient = createClient({ url: "file:kpis.db" });
            try {
              const localLegacyTables = await legacyClient.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('kpis_settings', 'kpis_data')"
              );
              const localNames = new Set(localLegacyTables.rows.map(r => String(r.name)));

              if (localNames.has('kpis_settings')) {
                const sRows = await legacyClient.execute("SELECT key, value FROM kpis_settings LIMIT 200");
                if (sRows.rows.length > 0) {
                  for (const r of sRows.rows) {
                    const k = String(r.key || '');
                    if (!k) continue;
                    await db.execute({
                      sql: "INSERT OR REPLACE INTO assessment_settings (key, value) VALUES (?, ?)",
                      args: [k, r.value !== null && r.value !== undefined ? String(r.value) : '']
                    });
                  }
                  for (const [lk, lv] of Object.entries(preservedLogos)) {
                    await db.execute({
                      sql: "INSERT OR REPLACE INTO assessment_settings (key, value) VALUES (?, ?)",
                      args: [lk, lv]
                    });
                  }
                  migratedAny = true;
                }
              }

              if (localNames.has('kpis_data')) {
                const colsRes = await legacyClient.execute("PRAGMA table_info(kpis_data)");
                const colNames = new Set(colsRes.rows.map(r => String(r.name)));
                const procExpr = colNames.has('Procedure') ? 'Procedure' : "''";
                const targetNameExpr = colNames.has('Target_Name') ? 'Target_Name' : "''";
                const targetJobExpr = colNames.has('Target_Job_ID') ? 'Target_Job_ID' : "''";

                const dRows = await legacyClient.execute(`
                  SELECT Date, Month, Year, Inspector, Department, Category,
                         Session_Number, Indicator, ${procExpr} as Procedure, Question, Answer, Note, Timestamp,
                         ${targetNameExpr} as Target_Name, ${targetJobExpr} as Target_Job_ID
                  FROM kpis_data
                  LIMIT 50000
                `);
                if (dRows.rows.length > 0) {
                  if (await isOnlyDefaultSeedData()) {
                    await db.execute("DELETE FROM assessment_data");
                  }
                  for (const r of dRows.rows) {
                    await db.execute({
                      sql: `INSERT INTO assessment_data (
                        Date, Month, Year, Inspector, Department, Category,
                        Session_Number, Indicator, Procedure, Question, Answer, Note, Timestamp,
                        Target_Name, Target_Job_ID
                      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                      args: [
                        r.Date ?? '', r.Month ?? null, r.Year ?? null,
                        r.Inspector ?? '', r.Department ?? '', r.Category ?? '',
                        r.Session_Number ?? 1, r.Indicator ?? '', r.Procedure ?? '',
                        r.Question ?? '', r.Answer ?? '', r.Note ?? '',
                        r.Timestamp ?? '', r.Target_Name ?? '', r.Target_Job_ID ?? ''
                      ]
                    });
                  }
                  migratedAny = true;
                }
              }
            } finally {
              legacyClient.close();
            }
          }
        }

        await db.execute({
          sql: "INSERT OR REPLACE INTO assessment_settings (key, value) VALUES (?, ?)",
          args: ['migrated_from_kpis', '1']
        });

        if (migratedAny) {
          invalidateAllCaches();
        }
      }
    } catch (migErr) {
      console.warn("Legacy KPIs migration notice:", migErr);
    }

    // 3. الترحيل لمرة واحدة إلى نظام المراكز المتعددة (Multi-Center Migration)
    const centersMigFlag = await db.execute({
      sql: "SELECT value FROM assessment_settings WHERE key = ? LIMIT 1",
      args: ['migrated_to_centers']
    });

    if (centersMigFlag.rows.length === 0) {
      const existingCentersRes = await db.execute("SELECT id, name FROM assessment_centers ORDER BY id ASC LIMIT 1");
      let defaultCenterId: number;
      let defaultCenterName = 'مستشفى المنيا الجامعي للعيون';

      const legacyHospitalRow = await db.execute({
        sql: "SELECT value FROM assessment_settings WHERE key = ? LIMIT 1",
        args: ['hospital_name']
      });
      if (legacyHospitalRow.rows.length > 0 && legacyHospitalRow.rows[0].value) {
        const rawName = String(legacyHospitalRow.rows[0].value).trim();
        try {
          const parsedName = JSON.parse(rawName);
          if (typeof parsedName === 'string' && parsedName.trim()) defaultCenterName = parsedName.trim();
        } catch {
          if (rawName) defaultCenterName = rawName;
        }
      }

      if (existingCentersRes.rows.length > 0) {
        defaultCenterId = Number(existingCentersRes.rows[0].id);
        defaultCenterName = String(existingCentersRes.rows[0].name || defaultCenterName);
      } else {
        const insCenter = await db.execute({
          sql: "INSERT INTO assessment_centers (name, created_at) VALUES (?, ?)",
          args: [defaultCenterName, new Date().toISOString()]
        });
        defaultCenterId = Number(insCenter.lastInsertRowid);
      }

      // نسخ الإعدادات السابقة إلى جدول center_settings الخاص بالمركز الافتراضي
      const oldSettingsRows = await db.execute("SELECT key, value FROM assessment_settings LIMIT 200");
      let copiedSettings = 0;
      for (const r of oldSettingsRows.rows) {
        const k = String(r.key || '');
        if (isExcludedSettingKey(k)) continue;
        await db.execute({
          sql: "INSERT OR IGNORE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
          args: [defaultCenterId, k, r.value !== null && r.value !== undefined ? String(r.value) : '']
        });
        copiedSettings++;
      }

      if (copiedSettings === 0) {
        await seedCenterSettings(defaultCenterId, defaultCenterName);
      } else {
        // ضمان وجود القيم الافتراضية المفقودة
        await seedCenterSettings(defaultCenterId, defaultCenterName);
      }

      // ربط جميع السجلات السابقة بالمركز الافتراضي
      await db.execute({
        sql: "UPDATE assessment_data SET center_id = ? WHERE center_id IS NULL",
        args: [defaultCenterId]
      });

      // بذر بيانات أولية إذا كان الجدول فارغاً تماماً
      const dataCheck = await db.execute("SELECT COUNT(*) as count FROM assessment_data");
      const dataCount = Number(dataCheck.rows[0].count);
      if (dataCount === 0) {
        const timestamp = new Date().toISOString();
        const seedSessions = [
          { date: '2026-10-05', m: 10, y: 2026, sess: 1, insp: 'د. محمد', dept: 'عناية مركزة', cat: 'أطباء', target: 'د. كريم أحمد', job: 'طبيب مقيم' },
          { date: '2026-10-08', m: 10, y: 2026, sess: 2, insp: 'مس سارة', dept: 'طوارئ', cat: 'تمريض', target: 'مريم علي', job: 'أخصائية تمريض' },
          { date: '2026-10-12', m: 10, y: 2026, sess: 3, insp: 'د. محمد', dept: 'عمليات', cat: 'أطباء', target: 'د. مصطفى خالد', job: 'استشاري جراحة' },
          { date: '2026-10-15', m: 10, y: 2026, sess: 4, insp: 'مس سارة', dept: 'حضانات', cat: 'تمريض', target: 'فاطمة محمود', job: 'فني تمريض' },
          { date: '2026-10-18', m: 10, y: 2026, sess: 5, insp: 'د. محمد', dept: 'داخلي', cat: 'عمال', target: 'حسن عبد الله', job: 'معاون خدمات' },
          { date: '2026-09-06', m: 9, y: 2026, sess: 1, insp: 'د. محمد', dept: 'عناية مركزة', cat: 'أطباء', target: 'د. كريم أحمد', job: 'طبيب مقيم' },
          { date: '2026-09-14', m: 9, y: 2026, sess: 2, insp: 'مس سارة', dept: 'طوارئ', cat: 'تمريض', target: 'مريم علي', job: 'أخصائية تمريض' },
          { date: '2026-09-22', m: 9, y: 2026, sess: 3, insp: 'د. محمد', dept: 'عمليات', cat: 'أطباء', target: 'د. مصطفى خالد', job: 'استشاري جراحة' }
        ];

        const initialKpis = [
          {
            indicator: 'نظافة الأيدي',
            procedure: 'غسل الأيدي وتطهيرها',
            question: 'هل قام بغسل الأيدي (اللحظة 1)؟',
            note: 'لم يلتزم قبل لمس المريض'
          },
          {
            indicator: 'الواقيات الشخصية',
            procedure: 'ارتداء القفازات الواقية',
            question: 'هل يرتدي القفازات عند اللزوم؟',
            note: 'لم يرتدي القفازات'
          }
        ];

        for (const s of seedSessions) {
          for (const k of initialKpis) {
            const isYes = s.sess % 3 !== 0;
            await db.execute({
              sql: `INSERT INTO assessment_data (
                center_id, Date, Month, Year, Inspector, Department, Category,
                Session_Number, Indicator, Procedure, Question, Answer, Note, Timestamp,
                Target_Name, Target_Job_ID
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
              args: [
                defaultCenterId, s.date, s.m, s.y, s.insp, s.dept, s.cat,
                s.sess, k.indicator, k.procedure, k.question,
                isYes ? 'Yes' : 'No',
                isYes ? '' : k.note,
                timestamp, s.target, s.job
              ]
            });
          }
        }
      }

      await db.execute({
        sql: "INSERT OR REPLACE INTO assessment_settings (key, value) VALUES (?, ?)",
        args: ['migrated_to_centers', '1']
      });
    }

    // 3b. إنشاء فهارس سريعة (Indexes) لمنع الفحص الكامل للجداول (Full Table Scan)
    try {
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_center_id ON assessment_data (center_id);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_center_my ON assessment_data (center_id, Month, Year);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_center_my_ind ON assessment_data (center_id, Month, Year, Indicator);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_center_ind_year ON assessment_data (center_id, Indicator, Year);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_center_target ON assessment_data (center_id, Target_Name, Target_Job_ID);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_center_settings_center ON center_settings (center_id);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_month_year ON assessment_data (Month, Year);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_month_year_ind ON assessment_data (Month, Year, Indicator);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_indicator ON assessment_data (Indicator);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_ind_year ON assessment_data (Indicator, Year);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_ind_proc ON assessment_data (Indicator, Procedure);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_ind_q ON assessment_data (Indicator, Question);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_session ON assessment_data (Month, Year, Indicator, Session_Number);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_target ON assessment_data (Target_Name, Target_Job_ID);");
      await db.execute("CREATE INDEX IF NOT EXISTS idx_assessment_data_date ON assessment_data (Date);");
    } catch (idxErr) {
      console.warn("Index creation notice:", idxErr);
    }

    isInitialized = true;
    console.log("Database initialized successfully!");
  } catch (err: any) {
    console.error("Database initialization error:", err);
    const errStr = String(err?.message || err);
    if ((errStr.includes("SQLITE_CORRUPT") || errStr.includes("malformed")) && retryCount === 0) {
      console.warn("Detected corrupted SQLite database file. Re-creating assessment.db...");
      resetDb();
      try {
        const dbPath = path.resolve(process.cwd(), "assessment.db");
        if (fs.existsSync(dbPath)) {
          fs.unlinkSync(dbPath);
        }
      } catch (e) {
        console.error("Error unlinking assessment.db:", e);
      }
      return ensureInitialized(1);
    }
    throw err;
  }
}

// قراءة بيانات الطلب (Request Body) بشكل متوافق مع Vercel و Node Middleware
async function getRequestBody(req: any): Promise<any> {
  if (req.body) {
    if (typeof req.body === 'string') {
      try { return JSON.parse(req.body); } catch(e) { return {}; }
    }
    return req.body;
  }
  return new Promise((resolve) => {
    let body = '';
    req.on('data', (chunk: any) => { body += chunk; });
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (e) {
        resolve({});
      }
    });
  });
}

// ============================================================================
// نظام التخزين المؤقت في الذاكرة (In-Memory Caching) معزول لكل مركز
// ============================================================================
interface CacheEntry<T> {
  data: T;
  timestamp: number;
}

// 1. التخزين المؤقت للإعدادات لكل مركز
const cachedSettingsByCenter = new Map<number, CacheEntry<any>>();
const SETTINGS_CACHE_TTL = 10 * 60 * 1000; // 10 دقائق

// 2. التخزين المؤقت لخريطة الإجراءات لكل مركز
const cachedProcMapByCenter = new Map<number, Record<string, string>>();

// 3. التخزين المؤقت لملخص التقارير (Reports Summary Cache)
export const summaryCache = new Map<string, CacheEntry<any[]>>();
const SUMMARY_CACHE_TTL = 2 * 60 * 1000; // دقيقتان

// 4. التخزين المؤقت لحالة الجلسة (Session Status Cache)
export const sessionStatusCache = new Map<string, CacheEntry<any>>();
const SESSION_STATUS_TTL = 30 * 1000; // 30 ثانية

// 5. التخزين المؤقت للوحة المؤشرات (Dashboard Cache)
export const dashboardCache = new Map<string, CacheEntry<any>>();
const DASHBOARD_CACHE_TTL = 2 * 60 * 1000; // دقيقتان

export function invalidateAllCaches() {
  cachedSettingsByCenter.clear();
  cachedProcMapByCenter.clear();
  summaryCache.clear();
  sessionStatusCache.clear();
  dashboardCache.clear();
}

export function invalidateCenterSettingsCache(centerId: number) {
  cachedSettingsByCenter.delete(centerId);
  cachedProcMapByCenter.delete(centerId);
}

// دالة تفريغ وتحديث كاش البيانات لمركز محدد عند حدوث عمليات كتابة جديدة
export function invalidateKpiDataCaches(centerId?: number, indicator?: string, _month?: number, _year?: number) {
  if (typeof centerId !== 'number') {
    summaryCache.clear();
    sessionStatusCache.clear();
    dashboardCache.clear();
    return;
  }
  const prefix = `${centerId}___`;
  for (const key of summaryCache.keys()) {
    if (key.startsWith(prefix)) summaryCache.delete(key);
  }
  for (const key of sessionStatusCache.keys()) {
    if (key.startsWith(prefix)) sessionStatusCache.delete(key);
  }
  for (const key of dashboardCache.keys()) {
    if (indicator) {
      if (key.startsWith(`${centerId}___${indicator}___`)) dashboardCache.delete(key);
    } else if (key.startsWith(prefix)) {
      dashboardCache.delete(key);
    }
  }
}

// تحديث الإعدادات في الذاكرة محلياً لمركز محدد بشكل فوري
export function updateCachedSettingsInMemory(centerId: number, newSettings: any) {
  const existing = cachedSettingsByCenter.get(centerId)?.data || {};
  cachedSettingsByCenter.set(centerId, {
    data: { ...existing, ...newSettings },
    timestamp: Date.now()
  });
  cachedProcMapByCenter.delete(centerId);
}

// التحقق من وجود المركز المطلوب
async function resolveCenter(rawCenterId: any): Promise<{ id: number; name: string }> {
  const parsed = Number(rawCenterId);
  if (!Number.isInteger(parsed) || parsed <= 0) {
    throw new Error('يرجى تسجيل الدخول واختيار المركز أولاً');
  }
  const res = await db.execute({
    sql: "SELECT id, name FROM assessment_centers WHERE id = ? LIMIT 1",
    args: [parsed]
  });
  if (res.rows.length === 0) {
    throw new Error('المركز المحدد غير موجود أو تم حذفه. يرجى اختيار مركز آخر.');
  }
  return { id: Number(res.rows[0].id), name: String(res.rows[0].name || '').trim() };
}

// دالة داخلية لجلب إعدادات مركز محدد مع الترشيد الأقصى
async function getAppSettingsInternal(centerId: number, forceRefresh = false) {
  const now = Date.now();
  const cached = cachedSettingsByCenter.get(centerId);
  if (!forceRefresh && cached && (now - cached.timestamp < SETTINGS_CACHE_TTL)) {
    return cached.data;
  }

  const centerRes = await db.execute({
    sql: "SELECT id, name FROM assessment_centers WHERE id = ? LIMIT 1",
    args: [centerId]
  });
  const centerName = centerRes.rows.length > 0 ? String(centerRes.rows[0].name || '').trim() : 'المركز';

  const rows = await db.execute({
    sql: "SELECT key, value FROM center_settings WHERE center_id = ? LIMIT 100",
    args: [centerId]
  });

  if (rows.rows.length === 0 && centerRes.rows.length > 0) {
    await seedCenterSettings(centerId, centerName);
  }

  const finalRows = rows.rows.length > 0
    ? rows
    : await db.execute({
        sql: "SELECT key, value FROM center_settings WHERE center_id = ? LIMIT 100",
        args: [centerId]
      });

  const settings: any = {};
  for (const r of finalRows.rows) {
    const key = r.key as string;
    if (isExcludedSettingKey(key)) continue;
    const val = r.value as string;
    try {
      settings[key] = JSON.parse(val);
    } catch {
      settings[key] = val;
    }
  }

  settings.center_id = centerId;
  settings.center_name = centerName;
  if (!settings.hospital_name) settings.hospital_name = centerName;
  if (!Array.isArray(settings.inspectors)) settings.inspectors = [];
  if (!Array.isArray(settings.departments)) settings.departments = [];
  if (!Array.isArray(settings.categories)) settings.categories = [];
  if (!Array.isArray(settings.indicators)) settings.indicators = [];
  if (!settings.indicator_targets || typeof settings.indicator_targets !== 'object') settings.indicator_targets = {};
  settings.header_logo_right = sanitizeLogoUrl(settings.header_logo_right);
  settings.header_logo_left = sanitizeLogoUrl(settings.header_logo_left);
  settings.indicator_all_or_none = sanitizeAllOrNoneMap(settings.indicator_all_or_none);

  cachedSettingsByCenter.set(centerId, { data: settings, timestamp: now });
  cachedProcMapByCenter.delete(centerId);
  return settings;
}

// بناء خريطة لربط كل سؤال بإجرائه التابع له لمركز محدد في الذاكرة
async function getQuestionToProcedureMap(centerId: number): Promise<Record<string, string>> {
  const existing = cachedProcMapByCenter.get(centerId);
  if (existing) {
    return existing;
  }
  const settings = await getAppSettingsInternal(centerId);
  const map: Record<string, string> = {};
  const inds = settings.indicators || [];
  for (const item of inds) {
    if (item && item.indicator && item.question) {
      const ind = String(item.indicator).trim();
      const q = String(item.question).trim();
      const proc = String(item.procedure || 'عام').trim();
      map[`${ind}___${q}`] = proc;
    }
  }
  cachedProcMapByCenter.set(centerId, map);
  return map;
}

// دالة موحدة لحساب نسب الالتزام الشهرية لكل مؤشر داخل مركز محدد
async function fetchMonthlyComplianceSummaries(
  centerId: number,
  settings: any,
  options: { monthFilter?: string; orderDir?: 'ASC' | 'DESC'; limit?: number } = {}
) {
  const { monthFilter, orderDir = 'DESC', limit } = options;
  let whereClause = ' WHERE center_id = ?';
  const sqlArgs: any[] = [centerId];
  if (monthFilter && monthFilter !== 'all') {
    const [y, m] = monthFilter.split('-').map(Number);
    if (Number.isFinite(y) && Number.isFinite(m) && m >= 1 && m <= 12) {
      whereClause += ' AND Month = ? AND Year = ?';
      sqlArgs.push(m, y);
    }
  }

  const direction = orderDir === 'ASC' ? 'ASC' : 'DESC';
  const limitClause = (typeof limit === 'number' && limit > 0) ? ` LIMIT ${Math.floor(limit)}` : '';

  const sql = `
    SELECT
      Year, Month, Indicator,
      SUM(sessionRecords) as totalRecords,
      COUNT(*) as sessionsCount,
      SUM(sessionYes) as totalYes,
      SUM(sessionValid) as totalValid,
      SUM(CASE WHEN sessionValid > 0 THEN 1 ELSE 0 END) as validSessionsCount,
      SUM(CASE WHEN sessionValid > 0 AND sessionNo = 0 THEN 1 ELSE 0 END) as compliantSessionsCount,
      SUM(CASE WHEN sessionValid > 0 THEN (sessionYes * 100.0 / sessionValid) ELSE 0 END) as sessionScoresSum
    FROM (
      SELECT
        Year, Month, TRIM(Indicator) as Indicator, COALESCE(Session_Number, 1) as Session_Number,
        COUNT(*) as sessionRecords,
        SUM(CASE WHEN Answer = 'Yes' THEN 1 ELSE 0 END) as sessionYes,
        SUM(CASE WHEN Answer = 'No' THEN 1 ELSE 0 END) as sessionNo,
        SUM(CASE WHEN Answer IN ('Yes', 'No') THEN 1 ELSE 0 END) as sessionValid
      FROM assessment_data
      ${whereClause}
      GROUP BY Year, Month, TRIM(Indicator), COALESCE(Session_Number, 1)
    ) s
    GROUP BY Year, Month, Indicator
    ORDER BY Year ${direction}, Month ${direction}, Indicator ASC${limitClause}
  `;

  const query = await db.execute({ sql, args: sqlArgs });
  return query.rows.map(r => {
    const m = Number(r.Month);
    const y = Number(r.Year);
    const indName = String(r.Indicator || 'غير محدد').trim();
    const totalValid = Number(r.totalValid) || 0;
    const totalYes = Number(r.totalYes) || 0;
    const validSessionsCount = Number(r.validSessionsCount) || 0;
    const compliantSessionsCount = Number(r.compliantSessionsCount) || 0;
    const sessionScoresSum = Number(r.sessionScoresSum) || 0;
    const isAllOrNone = isIndicatorAllOrNone(settings, indName);
    const rawPct = isAllOrNone
      ? (validSessionsCount > 0 ? (compliantSessionsCount / validSessionsCount) * 100 : 0)
      : (validSessionsCount > 0 ? sessionScoresSum / validSessionsCount : 0);
    const clampedPct = Number.isFinite(rawPct) ? Math.max(0, Math.min(100, rawPct)) : 0;
    const score = Math.round(clampedPct);
    const exactScore = Number(clampedPct.toFixed(1));
    return {
      month: `${y}-${('0' + m).slice(-2)}`,
      year: y,
      monthNum: m,
      indicator: indName,
      score,
      exactScore,
      totalYes,
      totalValid,
      sessionsCount: Number(r.sessionsCount) || 1,
      validSessionsCount,
      compliantSessionsCount,
      sessionScoresSum: Number(sessionScoresSum.toFixed(4)),
      isAllOrNone,
      totalRecords: Number(r.totalRecords) || 0
    };
  });
}

// دالة إضافة سؤال أو إجراء جديد إلى جميع الجلسات والنتائج المسجلة مسبقاً لهذا المؤشر داخل نفس المركز فقط
async function syncQuestionToExistingSessions(centerId: number, indicator: string, procedure: string, question: string): Promise<number> {
  const indTrim = String(indicator || '').trim();
  const procTrim = String(procedure || 'عام').trim();
  const qTrim = String(question || '').trim();
  if (!indTrim || !qTrim) return 0;

  const timestamp = new Date().toISOString();
  let addedCount = 0;

  try {
    const batchRes = await db.execute({
      sql: `INSERT INTO assessment_data (center_id, Date, Month, Year, Inspector, Department, Category, Session_Number, Indicator, Procedure, Question, Answer, Note, Timestamp, Target_Name, Target_Job_ID)
            SELECT 
              ?,
              COALESCE(s.Date, s.Year || '-' || substr('0' || s.Month, -2) || '-01'),
              s.Month, s.Year,
              COALESCE(s.Inspector, 'مسؤول التقييم'),
              COALESCE(s.Department, ''),
              COALESCE(s.Category, ''),
              COALESCE(s.Session_Number, 1),
              ?, ?, ?, 'Yes', '', ?,
              COALESCE(s.Target_Name, ''),
              COALESCE(s.Target_Job_ID, '')
            FROM (
              SELECT Month, Year, COALESCE(Session_Number, 1) as Session_Number,
                     MAX(Date) as Date, MAX(Inspector) as Inspector,
                     MAX(Department) as Department, MAX(Category) as Category,
                     MAX(Target_Name) as Target_Name, MAX(Target_Job_ID) as Target_Job_ID
              FROM assessment_data
              WHERE center_id = ? AND (TRIM(Indicator) = ? OR Indicator = ?)
              GROUP BY Month, Year, COALESCE(Session_Number, 1)
            ) s
            WHERE NOT EXISTS (
              SELECT 1 FROM assessment_data ex
              WHERE ex.center_id = ?
                AND ex.Month = s.Month 
                AND ex.Year = s.Year 
                AND COALESCE(ex.Session_Number, 1) = s.Session_Number
                AND (TRIM(ex.Indicator) = ? OR ex.Indicator = ?)
                AND (TRIM(ex.Question) = ? OR ex.Question = ?)
            )`,
      args: [centerId, indTrim, procTrim, qTrim, timestamp, centerId, indTrim, indicator, centerId, indTrim, indicator, qTrim, question]
    });

    addedCount = batchRes.rowsAffected || 0;

    if (addedCount === 0) {
      const fallbackCheck = await db.execute({
        sql: `SELECT COUNT(*) as count FROM assessment_data WHERE center_id = ? AND (TRIM(Indicator) = ? OR Indicator = ?)`,
        args: [centerId, indTrim, indicator]
      });

      if (Number(fallbackCheck.rows[0].count) === 0) {
        const otherRes = await db.execute({
          sql: `INSERT INTO assessment_data (center_id, Date, Month, Year, Inspector, Department, Category, Session_Number, Indicator, Procedure, Question, Answer, Note, Timestamp, Target_Name, Target_Job_ID)
                SELECT 
                  ?,
                  COALESCE(s.Date, s.Year || '-' || substr('0' || s.Month, -2) || '-01'),
                  s.Month, s.Year,
                  COALESCE(s.Inspector, 'مسؤول التقييم'),
                  COALESCE(s.Department, ''),
                  COALESCE(s.Category, ''),
                  COALESCE(s.Session_Number, 1),
                  ?, ?, ?, 'Yes', '', ?,
                  '', ''
                FROM (
                  SELECT Month, Year, 1 as Session_Number,
                         MAX(Date) as Date, MAX(Inspector) as Inspector,
                         MAX(Department) as Department, MAX(Category) as Category
                  FROM assessment_data
                  WHERE center_id = ?
                  GROUP BY Month, Year
                ) s
                WHERE NOT EXISTS (
                  SELECT 1 FROM assessment_data ex
                  WHERE ex.center_id = ?
                    AND ex.Month = s.Month 
                    AND ex.Year = s.Year 
                    AND (TRIM(ex.Indicator) = ? OR ex.Indicator = ?)
                    AND (TRIM(ex.Question) = ? OR ex.Question = ?)
                )`,
          args: [centerId, indTrim, procTrim, qTrim, timestamp, centerId, centerId, indTrim, indicator, qTrim, question]
        });
        addedCount = otherRes.rowsAffected || 0;
      }
    }

    await db.execute({
      sql: `UPDATE assessment_data SET Procedure = ? 
            WHERE center_id = ?
              AND (TRIM(Indicator) = ? OR Indicator = ?) 
              AND (TRIM(Question) = ? OR Question = ?) 
              AND (Procedure IS NULL OR TRIM(Procedure) = '' OR TRIM(Procedure) = 'عام')`,
      args: [procTrim, centerId, indTrim, indicator, qTrim, question]
    });
  } catch (err) {
    console.error("Error in syncQuestionToExistingSessions:", err);
  }

  return addedCount;
}

// دالة حذف وإلغاء سؤال نهائياً من جميع النتائج وسجلات التقييم المحفوظة داخل المركز فقط
async function removeQuestionFromExistingSessions(centerId: number, indicator: string, question: string): Promise<number> {
  const indTrim = String(indicator || '').trim();
  const qTrim = String(question || '').trim();
  if (!indTrim || !qTrim) return 0;
  const qClean = qTrim.replace(/[\?\؟\r\n\t]/g, '').trim();

  const delRes = await db.execute({
    sql: `DELETE FROM assessment_data 
          WHERE center_id = ?
            AND (TRIM(Indicator) = ? OR Indicator = ?) 
            AND (
              TRIM(Question) = ? 
              OR Question = ? 
              OR TRIM(REPLACE(REPLACE(Question, CHAR(13), ''), CHAR(10), '')) = ?
              OR REPLACE(TRIM(Question), '  ', ' ') = ?
              OR TRIM(REPLACE(REPLACE(REPLACE(REPLACE(Question, '؟', ''), '?', ''), CHAR(13), ''), CHAR(10), '')) = ?
            )`,
    args: [
      centerId,
      indicator,
      indTrim,
      question,
      qTrim,
      qTrim,
      qTrim.replace(/\s+/g, ' '),
      qClean
    ]
  });
  return delRes.rowsAffected || 0;
}

// جلب قائمة جميع المراكز مع ملخص السجلات والمؤشرات لكل مركز
async function listCentersWithStats() {
  const centersRes = await db.execute("SELECT id, name, created_at FROM assessment_centers ORDER BY id ASC LIMIT 500");
  const statsRes = await db.execute(`
    SELECT center_id,
           COUNT(*) as recordsCount,
           COUNT(DISTINCT Year || '-' || Month || '-' || TRIM(Indicator) || '-' || COALESCE(Session_Number, 1)) as sessionsCount,
           COUNT(DISTINCT TRIM(Indicator)) as activeIndicatorsCount
    FROM assessment_data
    WHERE center_id IS NOT NULL
    GROUP BY center_id
  `);
  const statsMap = new Map<number, { recordsCount: number; sessionsCount: number; activeIndicatorsCount: number }>();
  for (const r of statsRes.rows) {
    statsMap.set(Number(r.center_id), {
      recordsCount: Number(r.recordsCount || 0),
      sessionsCount: Number(r.sessionsCount || 0),
      activeIndicatorsCount: Number(r.activeIndicatorsCount || 0)
    });
  }

  const indSettingsRes = await db.execute("SELECT center_id, value FROM center_settings WHERE key = 'indicators' LIMIT 500");
  const indCountMap = new Map<number, number>();
  for (const r of indSettingsRes.rows) {
    try {
      const arr = JSON.parse(String(r.value || '[]'));
      if (Array.isArray(arr)) {
        const uniq = new Set(arr.map((x: any) => String(x?.indicator || '').trim()).filter(Boolean));
        indCountMap.set(Number(r.center_id), uniq.size);
      }
    } catch {
      // ignore invalid json
    }
  }

  return centersRes.rows.map(r => {
    const id = Number(r.id);
    const st = statsMap.get(id) || { recordsCount: 0, sessionsCount: 0, activeIndicatorsCount: 0 };
    return {
      id,
      name: String(r.name || '').trim(),
      createdAt: String(r.created_at || ''),
      recordsCount: st.recordsCount,
      sessionsCount: st.sessionsCount,
      indicatorsCount: indCountMap.get(id) ?? st.activeIndicatorsCount
    };
  });
}

// دوال مساعدة لدمج الإعدادات عند الاستيراد من قاعدة Turso سابقة
function mergeUniqueStrings(baseArr: any, incomingArr: any): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (list: any) => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      const s = String(item || '').trim();
      if (s && !seen.has(s)) {
        seen.add(s);
        out.push(s);
      }
    }
  };
  add(baseArr);
  add(incomingArr);
  return out;
}

function mergeUniqueIndicators(baseArr: any, incomingArr: any): any[] {
  const out: any[] = [];
  const seen = new Set<string>();
  const add = (list: any) => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      const ind = String(item.indicator || '').trim();
      const q = String(item.question || '').trim();
      if (!ind || !q) continue;
      const key = `${ind}___${q}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({
        indicator: ind,
        procedure: String(item.procedure || 'عام').trim() || 'عام',
        question: q,
        note: String(item.note || '').trim(),
        cats: Array.isArray(item.cats) ? item.cats.map((c: any) => String(c || '').trim()).filter(Boolean) : [],
        depts: Array.isArray(item.depts) ? item.depts.map((d: any) => String(d || '').trim()).filter(Boolean) : []
      });
    }
  };
  add(baseArr);
  add(incomingArr);
  return out;
}

// دالة المعالجة الرئيسية للـ API
export default async function handler(req: any, res: any) {
  // تفعيل CORS
  if (res.setHeader) {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "POST, GET, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  }

  if (req.method === "OPTIONS") {
    res.writeHead(200);
    res.end();
    return;
  }

  try {
    await ensureInitialized();

    const body = await getRequestBody(req);
    const action = body.action;
    const args = Array.isArray(body.args) ? body.args : [];
    const rawCenterId = body.centerId;

    let result: any = null;

    // إجراءات إدارة المراكز واستيراد Turso (لا تتطلب مركزاً نشطاً مسبقاً)
    if (action === 'getCenters') {
      result = await listCentersWithStats();
    } else if (action === 'enterCenterByName') {
      const nameRaw = String(args[0] || '').trim();
      if (!nameRaw) {
        result = { success: false, found: false, error: 'يرجى إدخال اسم المركز' };
      } else {
        const matchRes = await db.execute({
          sql: "SELECT id, name, created_at FROM assessment_centers WHERE TRIM(name) = ? COLLATE NOCASE LIMIT 1",
          args: [nameRaw]
        });
        if (matchRes.rows.length > 0) {
          const row = matchRes.rows[0];
          result = {
            success: true,
            found: true,
            center: {
              id: Number(row.id),
              name: String(row.name || '').trim(),
              createdAt: String(row.created_at || '')
            }
          };
        } else {
          result = { success: true, found: false };
        }
      }
    } else if (action === 'createCenter') {
      const nameRaw = String(args[0] || '').trim();
      const copyFromCenterIdRaw = args[1];
      if (!nameRaw) {
        result = { success: false, error: 'يرجى إدخال اسم المركز' };
      } else if (nameRaw.length > 150) {
        result = { success: false, error: 'اسم المركز طويل جداً (الحد الأقصى 150 حرفاً)' };
      } else {
        const dupRes = await db.execute({
          sql: "SELECT id FROM assessment_centers WHERE TRIM(name) = ? COLLATE NOCASE LIMIT 1",
          args: [nameRaw]
        });
        if (dupRes.rows.length > 0) {
          result = { success: false, error: 'يوجد مركز مسجل بنفس هذا الاسم بالفعل' };
        } else {
          const createdAt = new Date().toISOString();
          const ins = await db.execute({
            sql: "INSERT INTO assessment_centers (name, created_at) VALUES (?, ?)",
            args: [nameRaw, createdAt]
          });
          const newId = Number(ins.lastInsertRowid);
          const copyFromId = copyFromCenterIdRaw ? Number(copyFromCenterIdRaw) : null;
          await seedCenterSettings(newId, nameRaw, copyFromId);
          const centers = await listCentersWithStats();
          const created = centers.find(c => c.id === newId) || {
            id: newId,
            name: nameRaw,
            createdAt,
            recordsCount: 0,
            sessionsCount: 0,
            indicatorsCount: 2
          };
          result = { success: true, center: created, centers };
        }
      }
    } else if (action === 'deleteCenter') {
      const targetId = Number(args[0]);
      if (!Number.isInteger(targetId) || targetId <= 0) {
        result = { success: false, error: 'معرّف المركز غير صالح' };
      } else {
        const existsRes = await db.execute({
          sql: "SELECT id, name FROM assessment_centers WHERE id = ? LIMIT 1",
          args: [targetId]
        });
        if (existsRes.rows.length === 0) {
          result = { success: false, error: 'المركز غير موجود أو تم حذفه مسبقاً' };
        } else {
          const deletedName = String(existsRes.rows[0].name || '');
          const delDataRes = await db.execute({
            sql: "DELETE FROM assessment_data WHERE center_id = ?",
            args: [targetId]
          });
          await db.execute({
            sql: "DELETE FROM center_settings WHERE center_id = ?",
            args: [targetId]
          });
          await db.execute({
            sql: "DELETE FROM assessment_centers WHERE id = ?",
            args: [targetId]
          });
          invalidateCenterSettingsCache(targetId);
          invalidateKpiDataCaches(targetId);
          const remainingCenters = await listCentersWithStats();
          result = {
            success: true,
            deletedCenterId: targetId,
            deletedCenterName: deletedName,
            deletedRecordsCount: delDataRes.rowsAffected || 0,
            centers: remainingCenters
          };
        }
      }
    } else if (action === 'previewTursoImport') {
      const [sourceUrlRaw, sourceAuthTokenRaw] = args;
      const urlCheck = await assertSafeTursoUrl(sourceUrlRaw);
      if (!urlCheck.valid) {
        result = { success: false, error: urlCheck.error || 'رابط قاعدة بيانات Turso غير صالح' };
      } else {
        const authToken = typeof sourceAuthTokenRaw === 'string' && sourceAuthTokenRaw.trim()
          ? sourceAuthTokenRaw.trim()
          : undefined;
        const sourceClient = createClient({ url: urlCheck.url, authToken });
        try {
          const tablesRes = await sourceClient.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('assessment_data', 'kpis_data', 'center_settings', 'assessment_settings', 'kpis_settings', 'assessment_centers')"
          );
          const tableSet = new Set(tablesRes.rows.map(r => String(r.name)));

          let dataTable: 'assessment_data' | 'kpis_data' | null = null;
          let totalRecords = 0;

          if (tableSet.has('assessment_data')) {
            const c = await sourceClient.execute("SELECT COUNT(*) as cnt FROM assessment_data");
            totalRecords = Number(c.rows[0]?.cnt || 0);
            dataTable = 'assessment_data';
          }
          if ((!dataTable || totalRecords === 0) && tableSet.has('kpis_data')) {
            const c = await sourceClient.execute("SELECT COUNT(*) as cnt FROM kpis_data");
            const kCnt = Number(c.rows[0]?.cnt || 0);
            if (!dataTable || kCnt > totalRecords) {
              dataTable = 'kpis_data';
              totalRecords = kCnt;
            }
          }

          let settingsTable: 'center_settings' | 'assessment_settings' | 'kpis_settings' | null = null;
          if (tableSet.has('center_settings')) settingsTable = 'center_settings';
          else if (tableSet.has('assessment_settings')) settingsTable = 'assessment_settings';
          else if (tableSet.has('kpis_settings')) settingsTable = 'kpis_settings';

          let distinctIndicators = 0;
          let minMonth = '';
          let maxMonth = '';
          let hasCenterIdCol = false;
          const sourceCenters: Array<{ id: number; name: string; recordsCount: number }> = [];

          if (dataTable) {
            const colsRes = await sourceClient.execute(
              dataTable === 'assessment_data' ? "PRAGMA table_info(assessment_data)" : "PRAGMA table_info(kpis_data)"
            );
            const colNames = new Set(colsRes.rows.map(r => String(r.name)));
            hasCenterIdCol = colNames.has('center_id');

            const statsQuery = dataTable === 'assessment_data'
              ? `SELECT COUNT(DISTINCT TRIM(Indicator)) as indCnt,
                        MIN(Year * 100 + Month) as minYM,
                        MAX(Year * 100 + Month) as maxYM
                 FROM assessment_data
                 WHERE Year IS NOT NULL AND Month IS NOT NULL`
              : `SELECT COUNT(DISTINCT TRIM(Indicator)) as indCnt,
                        MIN(Year * 100 + Month) as minYM,
                        MAX(Year * 100 + Month) as maxYM
                 FROM kpis_data
                 WHERE Year IS NOT NULL AND Month IS NOT NULL`;
            const stRes = await sourceClient.execute(statsQuery);
            if (stRes.rows.length > 0) {
              distinctIndicators = Number(stRes.rows[0].indCnt || 0);
              const minYM = Number(stRes.rows[0].minYM || 0);
              const maxYM = Number(stRes.rows[0].maxYM || 0);
              if (minYM > 0) {
                minMonth = `${Math.floor(minYM / 100)}-${String(minYM % 100).padStart(2, '0')}`;
              }
              if (maxYM > 0) {
                maxMonth = `${Math.floor(maxYM / 100)}-${String(maxYM % 100).padStart(2, '0')}`;
              }
            }

            if (tableSet.has('assessment_centers') && hasCenterIdCol) {
              const scRes = await sourceClient.execute("SELECT id, name FROM assessment_centers ORDER BY id ASC LIMIT 200");
              const cntRes = await sourceClient.execute(
                dataTable === 'assessment_data'
                  ? "SELECT center_id, COUNT(*) as cnt FROM assessment_data WHERE center_id IS NOT NULL GROUP BY center_id"
                  : "SELECT center_id, COUNT(*) as cnt FROM kpis_data WHERE center_id IS NOT NULL GROUP BY center_id"
              );
              const cntMap = new Map<number, number>();
              for (const r of cntRes.rows) {
                cntMap.set(Number(r.center_id), Number(r.cnt || 0));
              }
              for (const r of scRes.rows) {
                const cid = Number(r.id);
                sourceCenters.push({
                  id: cid,
                  name: String(r.name || '').trim(),
                  recordsCount: cntMap.get(cid) || 0
                });
              }
            }
          }

          let detectedHospitalName = '';
          let settingsCount = 0;
          if (settingsTable) {
            const sRes = await sourceClient.execute(
              settingsTable === 'center_settings'
                ? "SELECT key, value FROM center_settings WHERE key = 'hospital_name' LIMIT 1"
                : settingsTable === 'assessment_settings'
                  ? "SELECT key, value FROM assessment_settings WHERE key = 'hospital_name' LIMIT 1"
                  : "SELECT key, value FROM kpis_settings WHERE key = 'hospital_name' LIMIT 1"
            );
            if (sRes.rows.length > 0 && sRes.rows[0].value) {
              const raw = String(sRes.rows[0].value).trim();
              try {
                const p = JSON.parse(raw);
                detectedHospitalName = typeof p === 'string' ? p.trim() : raw;
              } catch {
                detectedHospitalName = raw;
              }
            }
            const scCnt = await sourceClient.execute(
              settingsTable === 'center_settings'
                ? "SELECT COUNT(*) as cnt FROM center_settings"
                : settingsTable === 'assessment_settings'
                  ? "SELECT COUNT(*) as cnt FROM assessment_settings"
                  : "SELECT COUNT(*) as cnt FROM kpis_settings"
            );
            settingsCount = Number(scCnt.rows[0]?.cnt || 0);
          }

          if (!dataTable && !settingsTable) {
            result = {
              success: false,
              error: 'تم الاتصال بقاعدة البيانات، لكن لم يتم العثور على جداول التقييمات (assessment_data أو kpis_data).'
            };
          } else {
            result = {
              success: true,
              preview: {
                dataTable,
                settingsTable,
                totalRecords,
                distinctIndicators,
                minMonth,
                maxMonth,
                detectedHospitalName,
                settingsCount,
                sourceCenters
              }
            };
          }
        } catch (connErr: any) {
          result = {
            success: false,
            error: 'تعذر الاتصال بقاعدة بيانات Turso السابقة. يرجى التحقق من صحة الرابط ورمز المصادقة (Auth Token).'
          };
        } finally {
          try { sourceClient.close(); } catch { /* ignore */ }
        }
      }
    } else if (action === 'importFromTurso') {
      const payload = args[0] || {};
      const urlCheck = await assertSafeTursoUrl(payload.sourceUrl);
      if (!urlCheck.valid) {
        result = { success: false, error: urlCheck.error || 'رابط قاعدة بيانات Turso غير صالح' };
      } else {
        const authToken = typeof payload.sourceAuthToken === 'string' && payload.sourceAuthToken.trim()
          ? payload.sourceAuthToken.trim()
          : undefined;
        const importRecords = payload.importRecords !== false;
        const importSettings = payload.importSettings !== false;
        const duplicateMode: 'skip_duplicates' | 'append_all' | 'replace_existing' =
          payload.duplicateMode === 'replace_existing' || payload.duplicateMode === 'append_all'
            ? payload.duplicateMode
            : 'skip_duplicates';
        const sourceCenterIdFilter = payload.sourceCenterId ? Number(payload.sourceCenterId) : null;

        // تحديد أو إنشاء المركز المستهدف
        let targetCenter: { id: number; name: string } | null = null;
        if (payload.createNewCenter && typeof payload.newCenterName === 'string' && payload.newCenterName.trim()) {
          const newName = payload.newCenterName.trim();
          if (newName.length > 150) {
            result = { success: false, error: 'اسم المركز الجديد طويل جداً (الحد الأقصى 150 حرفاً)' };
          } else {
            const dup = await db.execute({
              sql: "SELECT id FROM assessment_centers WHERE TRIM(name) = ? COLLATE NOCASE LIMIT 1",
              args: [newName]
            });
            if (dup.rows.length > 0) {
              result = { success: false, error: 'يوجد مركز مسجل بنفس هذا الاسم بالفعل. اختره من القائمة أو أدخل اسماً آخر.' };
            } else {
              const ins = await db.execute({
                sql: "INSERT INTO assessment_centers (name, created_at) VALUES (?, ?)",
                args: [newName, new Date().toISOString()]
              });
              const cid = Number(ins.lastInsertRowid);
              await seedCenterSettings(cid, newName);
              targetCenter = { id: cid, name: newName };
            }
          }
        } else {
          try {
            targetCenter = await resolveCenter(payload.targetCenterId);
          } catch (e: any) {
            result = { success: false, error: e?.message || 'يرجى تحديد المركز المستهدف للاستيراد' };
          }
        }

        if (targetCenter && !result) {
          const sourceClient = createClient({ url: urlCheck.url, authToken });
          try {
            const tablesRes = await sourceClient.execute(
              "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('assessment_data', 'kpis_data', 'center_settings', 'assessment_settings', 'kpis_settings')"
            );
            const tableSet = new Set(tablesRes.rows.map(r => String(r.name)));

            let dataTable: 'assessment_data' | 'kpis_data' | null = null;
            if (tableSet.has('assessment_data')) {
              const c = await sourceClient.execute("SELECT COUNT(*) as cnt FROM assessment_data");
              if (Number(c.rows[0]?.cnt || 0) > 0 || !tableSet.has('kpis_data')) {
                dataTable = 'assessment_data';
              }
            }
            if (!dataTable && tableSet.has('kpis_data')) {
              dataTable = 'kpis_data';
            }

            let settingsTable: 'center_settings' | 'assessment_settings' | 'kpis_settings' | null = null;
            if (tableSet.has('center_settings')) settingsTable = 'center_settings';
            else if (tableSet.has('assessment_settings')) settingsTable = 'assessment_settings';
            else if (tableSet.has('kpis_settings')) settingsTable = 'kpis_settings';

            let importedSettingsCount = 0;
            let importedRecordsCount = 0;
            let skippedDuplicatesCount = 0;

            // 1. استيراد الإعدادات (المؤشرات، الأقسام، الفئات، القائمين بالتقييم، الأهداف، قاعدة All-or-None، اللوجوهات)
            if (importSettings && settingsTable) {
              let srcSettingsRows;
              if (settingsTable === 'center_settings' && sourceCenterIdFilter && Number.isInteger(sourceCenterIdFilter) && sourceCenterIdFilter > 0) {
                srcSettingsRows = await sourceClient.execute({
                  sql: "SELECT key, value FROM center_settings WHERE center_id = ? LIMIT 100",
                  args: [sourceCenterIdFilter]
                });
              } else if (settingsTable === 'center_settings') {
                srcSettingsRows = await sourceClient.execute("SELECT key, value FROM center_settings LIMIT 100");
              } else if (settingsTable === 'assessment_settings') {
                srcSettingsRows = await sourceClient.execute("SELECT key, value FROM assessment_settings LIMIT 100");
              } else {
                srcSettingsRows = await sourceClient.execute("SELECT key, value FROM kpis_settings LIMIT 100");
              }

              const parsedSrc: Record<string, any> = {};
              for (const r of srcSettingsRows.rows) {
                const k = String(r.key || '');
                if (isExcludedSettingKey(k)) continue;
                const rawV = r.value !== null && r.value !== undefined ? String(r.value) : '';
                try {
                  parsedSrc[k] = JSON.parse(rawV);
                } catch {
                  parsedSrc[k] = rawV;
                }
              }

              const allowedSettingKeys = new Set([
                'header_logo_right', 'header_logo_left',
                'inspectors', 'departments', 'categories', 'indicators',
                'indicator_targets', 'indicator_all_or_none'
              ]);

              const currentSettings = await getAppSettingsInternal(targetCenter.id, true);
              const shouldReplace = duplicateMode === 'replace_existing';

              for (const [k, incomingVal] of Object.entries(parsedSrc)) {
                if (!allowedSettingKeys.has(k)) continue;
                let finalVal: any = incomingVal;

                if (k === 'header_logo_right' || k === 'header_logo_left') {
                  finalVal = sanitizeLogoUrl(incomingVal);
                  if (!finalVal && !shouldReplace && currentSettings[k]) continue;
                } else if (k === 'inspectors' || k === 'departments' || k === 'categories') {
                  finalVal = shouldReplace
                    ? mergeUniqueStrings([], incomingVal)
                    : mergeUniqueStrings(currentSettings[k], incomingVal);
                } else if (k === 'indicators') {
                  finalVal = shouldReplace
                    ? mergeUniqueIndicators([], incomingVal)
                    : mergeUniqueIndicators(currentSettings.indicators, incomingVal);
                } else if (k === 'indicator_targets') {
                  const cleanObj = (incomingVal && typeof incomingVal === 'object' && !Array.isArray(incomingVal)) ? incomingVal : {};
                  finalVal = shouldReplace ? cleanObj : { ...(currentSettings.indicator_targets || {}), ...cleanObj };
                } else if (k === 'indicator_all_or_none') {
                  const cleanMap = sanitizeAllOrNoneMap(incomingVal);
                  finalVal = shouldReplace ? cleanMap : { ...(currentSettings.indicator_all_or_none || {}), ...cleanMap };
                }

                await db.execute({
                  sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
                  args: [targetCenter.id, k, typeof finalVal === 'string' ? finalVal : JSON.stringify(finalVal)]
                });
                importedSettingsCount++;
              }
            }

            // 2. استيراد سجلات التقييم
            if (importRecords && dataTable) {
              const colsRes = await sourceClient.execute(
                dataTable === 'assessment_data' ? "PRAGMA table_info(assessment_data)" : "PRAGMA table_info(kpis_data)"
              );
              const colNames = new Set(colsRes.rows.map(r => String(r.name)));
              const hasProc = colNames.has('Procedure');
              const hasTargetName = colNames.has('Target_Name');
              const hasTargetJob = colNames.has('Target_Job_ID');
              const hasCenterId = colNames.has('center_id');

              const procExpr = hasProc ? 'Procedure' : "''";
              const targetNameExpr = hasTargetName ? 'Target_Name' : "''";
              const targetJobExpr = hasTargetJob ? 'Target_Job_ID' : "''";

              let srcSql = `SELECT Date, Month, Year, Inspector, Department, Category, Session_Number, Indicator, ${procExpr} as Procedure, Question, Answer, Note, Timestamp, ${targetNameExpr} as Target_Name, ${targetJobExpr} as Target_Job_ID FROM ${dataTable}`;
              const srcArgs: any[] = [];
              if (hasCenterId && sourceCenterIdFilter && Number.isInteger(sourceCenterIdFilter) && sourceCenterIdFilter > 0) {
                srcSql += " WHERE center_id = ?";
                srcArgs.push(sourceCenterIdFilter);
              }
              srcSql += " LIMIT 50000";

              const srcRowsRes = await sourceClient.execute({ sql: srcSql, args: srcArgs });
              const srcRows = srcRowsRes.rows;

              if (duplicateMode === 'replace_existing') {
                await db.execute({
                  sql: "DELETE FROM assessment_data WHERE center_id = ?",
                  args: [targetCenter.id]
                });
              }

              const existingFingerprints = new Set<string>();
              const makeFingerprint = (r: any) => [
                String(r.Date ?? '').trim(),
                Number(r.Month ?? 0),
                Number(r.Year ?? 0),
                Number(r.Session_Number ?? 1),
                String(r.Indicator ?? '').trim(),
                String(r.Question ?? '').trim(),
                String(r.Answer ?? '').trim(),
                String(r.Department ?? '').trim(),
                String(r.Category ?? '').trim(),
                String(r.Target_Name ?? '').trim()
              ].join('\u001f');

              if (duplicateMode === 'skip_duplicates') {
                const exRowsRes = await db.execute({
                  sql: "SELECT Date, Month, Year, Session_Number, Indicator, Question, Answer, Department, Category, Target_Name FROM assessment_data WHERE center_id = ? LIMIT 50000",
                  args: [targetCenter.id]
                });
                for (const r of exRowsRes.rows) {
                  existingFingerprints.add(makeFingerprint(r));
                }
              }

              const toInsert: Array<{ sql: string; args: any[] }> = [];
              const nowIso = new Date().toISOString();
              const insertSql = `INSERT INTO assessment_data (
                center_id, Date, Month, Year, Inspector, Department, Category,
                Session_Number, Indicator, Procedure, Question, Answer, Note, Timestamp,
                Target_Name, Target_Job_ID
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`;

              for (const r of srcRows) {
                const fp = makeFingerprint(r);
                if (duplicateMode === 'skip_duplicates' && existingFingerprints.has(fp)) {
                  skippedDuplicatesCount++;
                  continue;
                }
                if (duplicateMode === 'skip_duplicates') {
                  existingFingerprints.add(fp);
                }

                toInsert.push({
                  sql: insertSql,
                  args: [
                    targetCenter.id,
                    r.Date !== null && r.Date !== undefined ? String(r.Date) : '',
                    r.Month !== null && r.Month !== undefined ? Number(r.Month) : null,
                    r.Year !== null && r.Year !== undefined ? Number(r.Year) : null,
                    r.Inspector !== null && r.Inspector !== undefined ? String(r.Inspector) : '',
                    r.Department !== null && r.Department !== undefined ? String(r.Department) : '',
                    r.Category !== null && r.Category !== undefined ? String(r.Category) : '',
                    r.Session_Number !== null && r.Session_Number !== undefined ? Number(r.Session_Number) : 1,
                    r.Indicator !== null && r.Indicator !== undefined ? String(r.Indicator) : '',
                    r.Procedure !== null && r.Procedure !== undefined ? String(r.Procedure) : '',
                    r.Question !== null && r.Question !== undefined ? String(r.Question) : '',
                    r.Answer !== null && r.Answer !== undefined ? String(r.Answer) : '',
                    r.Note !== null && r.Note !== undefined ? String(r.Note) : '',
                    r.Timestamp !== null && r.Timestamp !== undefined ? String(r.Timestamp) : nowIso,
                    r.Target_Name !== null && r.Target_Name !== undefined ? String(r.Target_Name) : '',
                    r.Target_Job_ID !== null && r.Target_Job_ID !== undefined ? String(r.Target_Job_ID) : ''
                  ]
                });
              }

              // الإدراج على دفعات (Batches of 100) لضمان سرعة وأمان الاستيراد
              const BATCH_SIZE = 100;
              for (let i = 0; i < toInsert.length; i += BATCH_SIZE) {
                const chunk = toInsert.slice(i, i + BATCH_SIZE);
                await db.batch(chunk, "write");
                importedRecordsCount += chunk.length;
              }
            }

            invalidateCenterSettingsCache(targetCenter.id);
            invalidateKpiDataCaches(targetCenter.id);
            const updatedCenters = await listCentersWithStats();

            result = {
              success: true,
              targetCenter,
              importedRecordsCount,
              skippedDuplicatesCount,
              importedSettingsCount,
              sourceTable: dataTable || settingsTable || '',
              centers: updatedCenters
            };
          } catch (importErr: any) {
            console.error("Turso import error:", importErr?.message || importErr);
            result = {
              success: false,
              error: 'حدث خطأ أثناء جلب البيانات من قاعدة بيانات Turso السابقة. تحقق من صحة الرابط ورمز المصادقة وحاول مجدداً.'
            };
          } finally {
            try { sourceClient.close(); } catch { /* ignore */ }
          }
        }
      }
    } else {
      // جميع الإجراءات التالية مرتبطة بمركز محدد (centerId إلزامي)
      const activeCenter = await resolveCenter(rawCenterId);
      const centerId = activeCenter.id;

      switch (action) {
        case 'getAppSettings':
          result = await getAppSettingsInternal(centerId);
          break;

        case 'saveAppSettings': {
          const newSettings = args[0] || {};
          const oldSettings = await getAppSettingsInternal(centerId);
          const oldIndicators = oldSettings.indicators || [];
          const newIndicators = newSettings.indicators || [];

          // مزامنة اسم المركز إذا تغيّر hospital_name ولم يتعارض مع مركز آخر
          if (typeof newSettings.hospital_name === 'string' && newSettings.hospital_name.trim()) {
            const trimmedFacilityName = newSettings.hospital_name.trim().slice(0, 150);
            newSettings.hospital_name = trimmedFacilityName;
            if (trimmedFacilityName !== activeCenter.name) {
              const dupCheck = await db.execute({
                sql: "SELECT id FROM assessment_centers WHERE TRIM(name) = ? COLLATE NOCASE AND id != ? LIMIT 1",
                args: [trimmedFacilityName, centerId]
              });
              if (dupCheck.rows.length === 0) {
                await db.execute({
                  sql: "UPDATE assessment_centers SET name = ? WHERE id = ?",
                  args: [trimmedFacilityName, centerId]
                });
                newSettings.center_name = trimmedFacilityName;
              }
            }
          }

          const keys = [
            'hospital_name',
            'header_logo_right', 'header_logo_left',
            'inspectors', 'departments', 'categories', 'indicators', 'indicator_targets', 'indicator_all_or_none'
          ];
          for (const k of keys) {
            let val = newSettings[k];
            if (val === undefined) continue;
            if (k === 'header_logo_right' || k === 'header_logo_left') {
              val = sanitizeLogoUrl(val);
              newSettings[k] = val;
            } else if (k === 'indicator_all_or_none') {
              const cleanMap = sanitizeAllOrNoneMap(val);
              newSettings[k] = cleanMap;
              val = JSON.stringify(cleanMap);
            } else if (typeof val !== 'string') {
              val = JSON.stringify(val);
            }
            await db.execute({
              sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
              args: [centerId, k, val]
            });
          }

          if (Array.isArray(newIndicators)) {
            if (Array.isArray(oldIndicators)) {
              for (const oldItem of oldIndicators) {
                const oldInd = String(oldItem.indicator || '').trim();
                const oldQ = String(oldItem.question || '').trim();
                if (!oldInd || !oldQ) continue;
                const stillExists = newIndicators.some((newItem: any) =>
                  String(newItem.indicator || '').trim() === oldInd &&
                  String(newItem.question || '').trim() === oldQ
                );
                if (!stillExists) {
                  await removeQuestionFromExistingSessions(centerId, oldInd, oldQ);
                }
              }
            }

            for (const newItem of newIndicators) {
              const newInd = String(newItem.indicator || '').trim();
              const newProc = String(newItem.procedure || 'عام').trim();
              const newQ = String(newItem.question || '').trim();
              if (!newInd || !newQ) continue;
              await syncQuestionToExistingSessions(centerId, newInd, newProc, newQ);
            }
          }

          updateCachedSettingsInMemory(centerId, newSettings);
          invalidateKpiDataCaches(centerId);
          result = true;
          break;
        }

        case 'toggleIndicatorAllOrNone': {
          const [indicatorRaw, enabledRaw] = args;
          const indicator = String(indicatorRaw || '').trim();
          const enabled = Boolean(enabledRaw);
          if (!indicator) {
            result = { success: false, error: 'اسم المؤشر غير محدد' };
            break;
          }
          const settings = await getAppSettingsInternal(centerId);
          const map = sanitizeAllOrNoneMap(settings.indicator_all_or_none);
          if (enabled) map[indicator] = true;
          else delete map[indicator];

          await db.execute({
            sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
            args: [centerId, 'indicator_all_or_none', JSON.stringify(map)]
          });
          updateCachedSettingsInMemory(centerId, { indicator_all_or_none: map });
          invalidateKpiDataCaches(centerId, indicator);

          result = { success: true, indicator, enabled, indicator_all_or_none: map };
          break;
        }


        case 'getSessionStatus': {
          const [_inspector, _dept, _category, indicator, dateStr] = args;
          const dateObj = new Date(dateStr);
          const m = dateObj.getMonth() + 1;
          const y = dateObj.getFullYear();
          const cacheKey = `${centerId}___${y}-${m}___${indicator}`;
          const now = Date.now();

          const cached = sessionStatusCache.get(cacheKey);
          if (cached && (now - cached.timestamp < SESSION_STATUS_TTL)) {
            result = cached.data;
            break;
          }

          const settings = await getAppSettingsInternal(centerId);
          const isAllOrNone = isIndicatorAllOrNone(settings, indicator);

          const query = await db.execute({
            sql: "SELECT Session_Number, Answer FROM assessment_data WHERE center_id = ? AND Month = ? AND Year = ? AND Indicator = ? LIMIT 2500",
            args: [centerId, m, y, indicator]
          });

          const sessionsMap: Record<number, { yes: number; no: number; total: number }> = {};
          let totalPreviousYes = 0;
          let totalPreviousValid = 0;
          for (const row of query.rows) {
            const sNum = Number(row.Session_Number) || 1;
            if (!sessionsMap[sNum]) sessionsMap[sNum] = { yes: 0, no: 0, total: 0 };
            const ans = String(row.Answer);
            if (ans !== 'NA') {
              sessionsMap[sNum].total++;
              totalPreviousValid++;
              if (ans === 'Yes') {
                sessionsMap[sNum].yes++;
                totalPreviousYes++;
              } else if (ans === 'No') {
                sessionsMap[sNum].no++;
              }
            }
          }

          const sessionNums = Object.keys(sessionsMap);
          let previousScoresSum = 0;
          let validSessionCount = 0;
          let compliantSessionCount = 0;

          for (const sNumStr of sessionNums) {
            const s = sessionsMap[Number(sNumStr)];
            if (s.total > 0) {
              validSessionCount++;
              const isSessCompliant = s.no === 0;
              if (isSessCompliant) compliantSessionCount++;
              previousScoresSum += isAllOrNone
                ? (isSessCompliant ? 100 : 0)
                : (s.yes / s.total) * 100;
            }
          }

          const count = sessionNums.length;
          const previousAverage = validSessionCount > 0
            ? (isAllOrNone
                ? Math.round((compliantSessionCount / validSessionCount) * 100)
                : Math.round(previousScoresSum / validSessionCount))
            : null;

          result = {
            nextSession: count + 1,
            currentCount: count,
            previousAverage: previousAverage,
            previousScoresSum: Number(previousScoresSum.toFixed(4)),
            previousYesCount: totalPreviousYes,
            previousTotalCount: totalPreviousValid,
            previousCompliantSessions: compliantSessionCount,
            previousValidSessions: validSessionCount,
            isAllOrNone: isAllOrNone,
            remaining: 999999,
            isFull: false
          };

          sessionStatusCache.set(cacheKey, { data: result, timestamp: now });
          break;
        }

        case 'submitKpiForm': {
          const form = args[0];
          if (!form || !form.date || !form.indicator) {
            result = { success: false, error: 'يرجى إدخال التاريخ والمؤشر' };
            break;
          }
          const dateObj = new Date(form.date);
          if (Number.isNaN(dateObj.getTime())) {
            result = { success: false, error: 'التاريخ المدخل غير صالح' };
            break;
          }
          const month = dateObj.getMonth() + 1;
          const year = dateObj.getFullYear();
          const timestampStr = new Date().toISOString();
          const dateStr = dateObj.toISOString().slice(0, 10);
          const procMap = await getQuestionToProcedureMap(centerId);

          for (const ans of (Array.isArray(form.answers) ? form.answers : [])) {
            const proc = ans.procedure || procMap[`${form.indicator}___${ans.question}`] || 'عام';
            await db.execute({
              sql: `INSERT INTO assessment_data (
                center_id, Date, Month, Year, Inspector, Department, Category, 
                Session_Number, Indicator, Procedure, Question, Answer, Note, Timestamp,
                Target_Name, Target_Job_ID
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
              args: [
                centerId,
                dateStr,
                month,
                year,
                (form.inspector || '').trim(),
                (form.department || '').trim(),
                (form.category || '').trim(),
                form.sessionNum,
                form.indicator,
                proc,
                ans.question,
                ans.answer,
                ans.note || '',
                timestampStr,
                (form.targetName || '').trim(),
                (form.targetJobId || '').trim()
              ]
            });
          }

          invalidateKpiDataCaches(centerId, form.indicator, month, year);
          result = { success: true, session: form.sessionNum };
          break;
        }

        case 'fetchKpiReport': {
          const monthStr = args[0];
          const indicatorFilter = args[1];
          if (!monthStr) {
            result = [];
            break;
          }
          const [y, m] = monthStr.split('-').map(Number);
          const procMap = await getQuestionToProcedureMap(centerId);

          let sql = "SELECT id, Month, Year, Date, Department, Category, Session_Number, Indicator, Procedure, Question, Answer, Note FROM assessment_data WHERE center_id = ? AND Month = ? AND Year = ?";
          const sqlArgs: any[] = [centerId, m, y];
          if (indicatorFilter) {
            sql += " AND Indicator = ?";
            sqlArgs.push(indicatorFilter);
          }
          sql += " ORDER BY Session_Number ASC, id ASC LIMIT 2500";

          const query = await db.execute({ sql, args: sqlArgs });

          result = query.rows.map(r => {
            const ind = String(r.Indicator || '').trim();
            const q = String(r.Question || '').trim();
            return {
              id: r.id,
              month: `${r.Year}-${("0" + r.Month).slice(-2)}`,
              date: r.Date,
              department: r.Department,
              category: r.Category,
              sessionNumber: r.Session_Number,
              indicator: r.Indicator,
              procedure: r.Procedure || procMap[`${ind}___${q}`] || 'عام',
              question: r.Question,
              answer: r.Answer,
              note: r.Note
            };
          });
          break;
        }

        case 'fetchReportsSummary': {
          const monthFilter = args[0];
          const cacheKey = `${centerId}___${monthFilter || 'all'}`;
          const now = Date.now();

          const cached = summaryCache.get(cacheKey);
          if (cached && (now - cached.timestamp < SUMMARY_CACHE_TTL)) {
            result = cached.data;
            break;
          }

          const settings = await getAppSettingsInternal(centerId);
          const summary = await fetchMonthlyComplianceSummaries(centerId, settings, {
            monthFilter,
            orderDir: 'DESC',
            limit: 500
          });

          summaryCache.set(cacheKey, { data: summary, timestamp: now });
          result = summary;
          break;
        }

        case 'fetchSelectedReports': {
          const items = args[0];
          const procMap = await getQuestionToProcedureMap(centerId);
          const allResults: any[] = [];

          if (items === 'all' || !Array.isArray(items) || items.length === 0) {
            const query = await db.execute({
              sql: "SELECT id, Month, Year, Date, Department, Category, Session_Number, Indicator, Procedure, Question, Answer, Note FROM assessment_data WHERE center_id = ? ORDER BY Year DESC, Month DESC, Indicator ASC, id ASC LIMIT 5000",
              args: [centerId]
            });
            for (const r of query.rows) {
              const ind = String(r.Indicator || '').trim();
              const q = String(r.Question || '').trim();
              const m = Number(r.Month);
              const y = Number(r.Year);
              allResults.push({
                id: r.id,
                month: `${y}-${("0" + m).slice(-2)}`,
                date: r.Date,
                department: r.Department,
                category: r.Category,
                sessionNumber: r.Session_Number,
                indicator: r.Indicator,
                procedure: r.Procedure || procMap[`${ind}___${q}`] || 'عام',
                question: r.Question,
                answer: r.Answer,
                note: r.Note
              });
            }
          } else {
            for (const item of items) {
              if (!item.month || !item.indicator) continue;
              const [y, m] = item.month.split('-').map(Number);
              const query = await db.execute({
                sql: "SELECT id, Month, Year, Date, Department, Category, Session_Number, Indicator, Procedure, Question, Answer, Note FROM assessment_data WHERE center_id = ? AND Month = ? AND Year = ? AND Indicator = ? ORDER BY id ASC LIMIT 2000",
                args: [centerId, m, y, item.indicator]
              });
              for (const r of query.rows) {
                const ind = String(r.Indicator || '').trim();
                const q = String(r.Question || '').trim();
                allResults.push({
                  id: r.id,
                  month: item.month,
                  date: r.Date,
                  department: r.Department,
                  category: r.Category,
                  sessionNumber: r.Session_Number,
                  indicator: r.Indicator,
                  procedure: r.Procedure || procMap[`${ind}___${q}`] || 'عام',
                  question: r.Question,
                  answer: r.Answer,
                  note: r.Note
                });
              }
            }
          }
          result = allResults;
          break;
        }

        case 'fetchAllResultsForExcel': {
          const procMap = await getQuestionToProcedureMap(centerId);
          const query = await db.execute({
            sql: "SELECT id, Month, Year, Date, Inspector, Department, Category, Session_Number, Indicator, Procedure, Question, Answer, Note, Target_Name, Target_Job_ID FROM assessment_data WHERE center_id = ? ORDER BY Year DESC, Month DESC, Indicator ASC, COALESCE(Session_Number, 1) ASC, id ASC LIMIT 15000",
            args: [centerId]
          });
          result = query.rows.map(r => {
            const ind = String(r.Indicator || '').trim();
            const q = String(r.Question || '').trim();
            const m = Number(r.Month);
            const y = Number(r.Year);
            return {
              id: r.id,
              month: `${y}-${("0" + m).slice(-2)}`,
              date: r.Date || `${y}-${("0" + m).slice(-2)}-01`,
              inspector: r.Inspector || '',
              department: r.Department || '',
              category: r.Category || '',
              sessionNumber: r.Session_Number !== null && r.Session_Number !== undefined ? Number(r.Session_Number) : 1,
              indicator: r.Indicator,
              procedure: r.Procedure || procMap[`${ind}___${q}`] || 'عام',
              question: r.Question,
              answer: r.Answer,
              note: r.Note || '',
              targetName: r.Target_Name || '',
              targetJobId: r.Target_Job_ID || ''
            };
          });
          break;
        }

        case 'fetchIndicatorRecordsForEdit': {
          const [monthStr, indicator] = args;
          if (!monthStr || !indicator) {
            result = [];
            break;
          }
          const [y, m] = monthStr.split('-').map(Number);
          const procMap = await getQuestionToProcedureMap(centerId);
          const query = await db.execute({
            sql: "SELECT id, Date, Month, Year, Inspector, Department, Category, Session_Number, Indicator, Procedure, Question, Answer, Note, Target_Name FROM assessment_data WHERE center_id = ? AND Month = ? AND Year = ? AND Indicator = ? ORDER BY Session_Number ASC, id ASC LIMIT 2000",
            args: [centerId, m, y, indicator]
          });
          result = query.rows.map(r => {
            const ind = String(r.Indicator || '').trim();
            const q = String(r.Question || '').trim();
            return {
              id: r.id,
              date: r.Date,
              month: r.Month,
              year: r.Year,
              inspector: r.Inspector,
              department: r.Department,
              category: r.Category,
              sessionNumber: r.Session_Number,
              indicator: r.Indicator,
              procedure: r.Procedure || procMap[`${ind}___${q}`] || 'عام',
              question: r.Question,
              answer: r.Answer,
              note: r.Note,
              targetName: r.Target_Name
            };
          });
          break;
        }

        case 'updateKpiRecords': {
          const recordsToUpdate = args[0];
          if (Array.isArray(recordsToUpdate)) {
            for (const rec of recordsToUpdate) {
              if (rec.id) {
                await db.execute({
                  sql: "UPDATE assessment_data SET Answer = ?, Note = ?, Department = ?, Category = ? WHERE id = ? AND center_id = ?",
                  args: [rec.answer, rec.note || '', rec.department || '', rec.category || '', rec.id, centerId]
                });
              }
            }
          }
          invalidateKpiDataCaches(centerId);
          result = { success: true };
          break;
        }

        case 'deleteKpiReport': {
          const [monthStr, indicator] = args;
          if (!monthStr || !indicator) {
            result = { success: false, error: 'بيانات غير مكتملة' };
            break;
          }
          const [y, m] = monthStr.split('-').map(Number);
          await db.execute({
            sql: "DELETE FROM assessment_data WHERE center_id = ? AND Month = ? AND Year = ? AND Indicator = ?",
            args: [centerId, m, y, indicator]
          });
          invalidateKpiDataCaches(centerId, indicator, m, y);
          result = { success: true };
          break;
        }

        case 'cloneKpiReport': {
          const [targetMonth, targetDate, targetIndicator, records] = args;
          if (!targetMonth || !targetIndicator || !Array.isArray(records) || records.length === 0) {
            result = { success: false, error: 'بيانات غير مكتملة للنسخ' };
            break;
          }
          const [y, m] = targetMonth.split('-').map(Number);
          const timestamp = new Date().toISOString();
          const finalDate = targetDate || `${y}-${("0" + m).slice(-2)}-01`;
          const procMap = await getQuestionToProcedureMap(centerId);

          for (const r of records) {
            const proc = r.procedure || procMap[`${targetIndicator}___${r.question}`] || 'عام';
            await db.execute({
              sql: `INSERT INTO assessment_data (
                center_id, Date, Month, Year, Inspector, Department, Category, Session_Number,
                Indicator, Procedure, Question, Answer, Note, Timestamp, Target_Name, Target_Job_ID
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
              args: [
                centerId,
                finalDate,
                m,
                y,
                r.inspector || '',
                r.department || '',
                r.category || '',
                r.sessionNumber || 1,
                targetIndicator,
                proc,
                r.question || '',
                r.answer || 'Yes',
                r.note || '',
                timestamp,
                r.targetName || '',
                r.targetJobId || ''
              ]
            });
          }
          result = { success: true, count: records.length };
          invalidateKpiDataCaches(centerId, targetIndicator, m, y);
          break;
        }

        case 'multiplyKpiSessions': {
          const [monthStr, indicator, multiplierRaw, optionsRaw] = args;
          const multiplier = Math.max(2, parseInt(multiplierRaw, 10) || 2);
          const options = optionsRaw || {};

          if (!monthStr || !indicator) {
            result = { success: false, error: 'بيانات غير مكتملة لمضاعفة الجلسات' };
            break;
          }

          const [y, m] = monthStr.split('-').map(Number);
          const query = await db.execute({
            sql: "SELECT id, Date, Month, Year, Inspector, Department, Category, Session_Number, Indicator, Procedure, Question, Answer, Note, Target_Name, Target_Job_ID FROM assessment_data WHERE center_id = ? AND Month = ? AND Year = ? AND Indicator = ? ORDER BY Session_Number ASC, id ASC LIMIT 3000",
            args: [centerId, m, y, indicator]
          });

          const rows = query.rows;
          if (!rows || rows.length === 0) {
            result = { success: false, error: 'لا توجد جلسات أو سجلات مسجلة لهذا المؤشر في هذا الشهر للمضاعفة' };
            break;
          }

          const sessionsMap: Record<number, any[]> = {};
          for (const r of rows) {
            const sNum = Number(r.Session_Number !== undefined ? r.Session_Number : r.session_number) || 1;
            if (!sessionsMap[sNum]) {
              sessionsMap[sNum] = [];
            }
            sessionsMap[sNum].push(r);
          }

          const existingSessionNumbers = Object.keys(sessionsMap).map(Number).sort((a, b) => a - b);
          const currentSessionsCount = existingSessionNumbers.length;
          const maxExistingSession = existingSessionNumbers.length > 0
            ? Math.max(...existingSessionNumbers)
            : 0;

          const timestamp = new Date().toISOString();
          const procMap = await getQuestionToProcedureMap(centerId);
          let addedRecordsCount = 0;
          let addedSessionsCount = 0;
          const cycles = multiplier - 1;

          for (let cycle = 1; cycle <= cycles; cycle++) {
            for (let i = 0; i < existingSessionNumbers.length; i++) {
              const origSessionNum = existingSessionNumbers[i];
              const recordsInSession = sessionsMap[origSessionNum] || [];

              addedSessionsCount++;
              const newSessionNumber = maxExistingSession + addedSessionsCount;

              let sessionDate: string;
              if (options.dateMode === 'custom' && options.customDate) {
                sessionDate = options.customDate;
              } else if (options.dateMode === 'today') {
                sessionDate = new Date().toISOString().slice(0, 10);
              } else {
                sessionDate = recordsInSession[0]?.Date || recordsInSession[0]?.date || `${y}-${("0" + m).slice(-2)}-01`;
              }

              for (const r of recordsInSession) {
                const ind = String(r.Indicator || r.indicator || indicator).trim();
                const q = String(r.Question || r.question || '').trim();
                const proc = r.Procedure || r.procedure || procMap[`${ind}___${q}`] || 'عام';

                let answer = String(r.Answer || r.answer || 'Yes');
                let note = String(r.Note || r.note || '');

                if (options.slightVariation && Math.random() < 0.05) {
                  if (answer === 'Yes') {
                    answer = 'No';
                    note = 'عدم التزام تم رصده في الجلسة الإضافية';
                  }
                }

                await db.execute({
                  sql: `INSERT INTO assessment_data (
                    center_id, Date, Month, Year, Inspector, Department, Category, Session_Number,
                    Indicator, Procedure, Question, Answer, Note, Timestamp, Target_Name, Target_Job_ID
                  ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
                  args: [
                    centerId,
                    sessionDate,
                    m,
                    y,
                    r.Inspector || r.inspector || '',
                    r.Department || r.department || '',
                    r.Category || r.category || '',
                    newSessionNumber,
                    indicator,
                    proc,
                    q,
                    answer,
                    note,
                    timestamp,
                    r.Target_Name || r.target_name || '',
                    r.Target_Job_ID || r.target_job_id || ''
                  ]
                });
                addedRecordsCount++;
              }
            }
          }

          invalidateKpiDataCaches(centerId, indicator, m, y);

          const totalSessionsCount = currentSessionsCount + addedSessionsCount;
          result = {
            success: true,
            addedSessionsCount,
            totalSessionsCount,
            addedRecordsCount,
            multiplier,
            month: monthStr,
            indicator
          };
          break;
        }

        case 'deleteProcedureFromIndicator': {
          const [indicatorRaw, procedureRaw] = args;
          const indicator = String(indicatorRaw || '').trim();
          const procedure = String(procedureRaw || '').trim();

          if (!indicator || !procedure) {
            result = { success: false, error: 'المؤشر أو الإجراء غير محدد' };
            break;
          }

          const settings = await getAppSettingsInternal(centerId);
          const rawIndicators = settings.indicators || [];
          const questionsToDelete: string[] = [];
          const remainingIndicators: any[] = [];

          for (const item of rawIndicators) {
            const itemInd = String(item.indicator || '').trim();
            const itemProc = String(item.procedure || 'عام').trim();
            if (itemInd === indicator && itemProc === procedure) {
              if (item.question) questionsToDelete.push(String(item.question).trim());
            } else {
              remainingIndicators.push(item);
            }
          }

          await db.execute({
            sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
            args: [centerId, 'indicators', JSON.stringify(remainingIndicators)]
          });

          let deletedRowsCount = 0;
          if (questionsToDelete.length > 0) {
            const placeholders = questionsToDelete.map(() => '?').join(',');
            const delRes = await db.execute({
              sql: `DELETE FROM assessment_data WHERE center_id = ? AND Indicator = ? AND (TRIM(Procedure) = ? OR TRIM(Procedure) IS NULL OR Procedure = '' OR Question IN (${placeholders}))`,
              args: [centerId, indicator, procedure, ...questionsToDelete]
            });
            deletedRowsCount = delRes.rowsAffected || 0;
          } else {
            const delRes = await db.execute({
              sql: "DELETE FROM assessment_data WHERE center_id = ? AND Indicator = ? AND (TRIM(Procedure) = ? OR Procedure = ?)",
              args: [centerId, indicator, procedure, procedure]
            });
            deletedRowsCount = delRes.rowsAffected || 0;
          }

          updateCachedSettingsInMemory(centerId, { indicators: remainingIndicators });
          invalidateKpiDataCaches(centerId, indicator);

          result = {
            success: true,
            indicator,
            procedure,
            deletedFromReports: deletedRowsCount,
            questionsDeleted: questionsToDelete.length
          };
          break;
        }

        case 'renameProcedure': {
          const [indicatorRaw, oldProcRaw, newProcRaw, updateHistorical] = args;
          const indicator = String(indicatorRaw || '').trim();
          const oldProc = String(oldProcRaw || '').trim();
          const newProc = String(newProcRaw || '').trim();

          if (!indicator || !oldProc || !newProc) {
            result = { success: false, error: 'المؤشر أو اسم الإجراء غير صالح' };
            break;
          }

          const settings = await getAppSettingsInternal(centerId);
          let indicators = settings.indicators || [];
          let modified = false;

          indicators = indicators.map((item: any) => {
            if (item && String(item.indicator || '').trim() === indicator && String(item.procedure || 'عام').trim() === oldProc) {
              modified = true;
              return { ...item, procedure: newProc };
            }
            return item;
          });

          if (modified) {
            await db.execute({
              sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
              args: [centerId, 'indicators', JSON.stringify(indicators)]
            });
          }

          let updatedHistoricalCount = 0;
          if (updateHistorical !== false) {
            const updRes = await db.execute({
              sql: "UPDATE assessment_data SET Procedure = ? WHERE center_id = ? AND Indicator = ? AND (TRIM(Procedure) = ? OR Procedure = ?)",
              args: [newProc, centerId, indicator, oldProc, oldProc]
            });
            updatedHistoricalCount = updRes.rowsAffected || 0;
          }

          updateCachedSettingsInMemory(centerId, { indicators });
          invalidateKpiDataCaches(centerId, indicator);

          result = { success: true, updatedHistoricalCount };
          break;
        }

        case 'addProcedureToIndicator':
        case 'addProcedureItemToReports': {
          const [newItemOrInd, secondArg, thirdArg, fourthArg, fifthArg] = args;
          let indicator = '';
          let procedure = '';
          let question = '';
          let note = '';
          let addToExistingReports = true;

          if (typeof newItemOrInd === 'object' && newItemOrInd !== null) {
            indicator = String(newItemOrInd.indicator || '').trim();
            procedure = String(newItemOrInd.procedure || 'عام').trim();
            question = String(newItemOrInd.question || '').trim();
            note = String(newItemOrInd.note || '').trim();
            addToExistingReports = secondArg !== false;
          } else {
            indicator = String(newItemOrInd || '').trim();
            procedure = String(secondArg || 'عام').trim();
            question = String(thirdArg || '').trim();
            note = String(fourthArg || '').trim();
            addToExistingReports = fifthArg !== false;
          }

          if (!indicator || !question) {
            result = { success: false, error: 'المؤشر والسؤال مطلوبان' };
            break;
          }

          if (!procedure) procedure = 'عام';

          const settings = await getAppSettingsInternal(centerId);
          const indicators = settings.indicators || [];
          const exists = indicators.some((i: any) =>
            String(i.indicator || '').trim() === indicator &&
            String(i.procedure || 'عام').trim() === procedure &&
            String(i.question || '').trim() === question
          );

          if (!exists) {
            indicators.push({
              indicator,
              procedure,
              question,
              note,
              cats: [],
              depts: []
            });
            await db.execute({
              sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
              args: [centerId, 'indicators', JSON.stringify(indicators)]
            });
          }

          let addedToSessionsCount = 0;
          if (addToExistingReports !== false) {
            addedToSessionsCount = await syncQuestionToExistingSessions(centerId, indicator, procedure, question);
          }

          updateCachedSettingsInMemory(centerId, { indicators });
          invalidateKpiDataCaches(centerId, indicator);

          result = { success: true, addedToSessionsCount, indicator, procedure, question };
          break;
        }

        case 'deleteQuestionFromIndicator': {
          const [indicatorRaw, questionRaw] = args;
          const indicator = String(indicatorRaw || '').trim();
          const question = String(questionRaw || '').trim();

          if (!indicator || !question) {
            result = { success: false, error: 'المؤشر أو السؤال غير محدد' };
            break;
          }

          const cleanStr = (s: string) => String(s || '').replace(/[\r\n\t]/g, '').trim();
          const targetInd = cleanStr(indicator);
          const targetQ = cleanStr(question);

          const settings = await getAppSettingsInternal(centerId);
          const indicators = (settings.indicators || []).filter((i: any) => {
            const itemInd = cleanStr(i.indicator);
            const itemQ = cleanStr(i.question);
            return !(itemInd === targetInd && itemQ === targetQ);
          });
          await db.execute({
            sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
            args: [centerId, 'indicators', JSON.stringify(indicators)]
          });

          const deletedRows = await removeQuestionFromExistingSessions(centerId, indicator, question);

          updateCachedSettingsInMemory(centerId, { indicators });
          invalidateKpiDataCaches(centerId, indicator);

          result = {
            success: true,
            indicator,
            question,
            deletedFromReports: deletedRows
          };
          break;
        }

        case 'renameIndicator': {
          const [oldNameRaw, newNameRaw, updateHistorical] = args;
          const oldName = String(oldNameRaw || '').trim();
          const newName = String(newNameRaw || '').trim();

          if (!oldName || !newName) {
            result = { success: false, error: 'اسم المؤشر غير صالح' };
            break;
          }

          const settings = await getAppSettingsInternal(centerId);
          let indicators = settings.indicators || [];
          let modified = false;

          indicators = indicators.map((item: any) => {
            if (item && String(item.indicator || '').trim() === oldName) {
              modified = true;
              return { ...item, indicator: newName };
            }
            return item;
          });

          const targets = settings.indicator_targets || {};
          if (targets[oldName] !== undefined) {
            targets[newName] = targets[oldName];
            delete targets[oldName];
          }

          const allOrNoneMap = sanitizeAllOrNoneMap(settings.indicator_all_or_none);
          if (allOrNoneMap[oldName]) {
            allOrNoneMap[newName] = true;
            delete allOrNoneMap[oldName];
          }

          await db.execute({
            sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
            args: [centerId, 'indicators', JSON.stringify(indicators)]
          });
          await db.execute({
            sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
            args: [centerId, 'indicator_targets', JSON.stringify(targets)]
          });
          await db.execute({
            sql: "INSERT OR REPLACE INTO center_settings (center_id, key, value) VALUES (?, ?, ?)",
            args: [centerId, 'indicator_all_or_none', JSON.stringify(allOrNoneMap)]
          });

          let updatedRecordsCount = 0;
          if (updateHistorical !== false) {
            const updateRes = await db.execute({
              sql: "UPDATE assessment_data SET Indicator = ? WHERE center_id = ? AND Indicator = ?",
              args: [newName, centerId, oldName]
            });
            updatedRecordsCount = updateRes.rowsAffected || 0;
          }

          updateCachedSettingsInMemory(centerId, {
            indicators,
            indicator_targets: targets,
            indicator_all_or_none: allOrNoneMap
          });
          invalidateKpiDataCaches(centerId);

          result = { success: true, oldName, newName, updatedRecordsCount, settingsUpdated: modified };
          break;
        }

        case 'fetchIndividualAssessments': {
          const query = await db.execute({
            sql: `
              SELECT Date, Month, Year, Inspector, Department, Category, Session_Number, Indicator, Question, Answer, Note, Target_Name, Target_Job_ID 
              FROM assessment_data 
              WHERE center_id = ?
                AND ((Target_Name IS NOT NULL AND TRIM(Target_Name) != '') OR (Target_Job_ID IS NOT NULL AND TRIM(Target_Job_ID) != ''))
              ORDER BY Year DESC, Month DESC, id DESC
              LIMIT 3000
            `,
            args: [centerId]
          });
          const data = query.rows;

          const sessions: Record<string, any> = {};

          for (const r of data) {
            const name = r.Target_Name ? String(r.Target_Name).trim() : '';
            const jobId = r.Target_Job_ID ? String(r.Target_Job_ID).trim() : '';

            if (!name && !jobId) continue;

            const groupingKey = `${r.Date}_${r.Inspector}_${r.Department}_${r.Category}_${r.Session_Number}_${name}`;

            if (!sessions[groupingKey]) {
              sessions[groupingKey] = {
                date: r.Date,
                month: r.Month,
                year: r.Year,
                indicator: r.Indicator,
                name: name,
                jobId: jobId,
                totalQuestions: 0,
                yesCount: 0,
                notes: [],
              };
            }

            const qText = r.Question;
            const ans = r.Answer;
            if (ans !== 'NA') {
              sessions[groupingKey].totalQuestions++;
              if (ans === 'Yes') sessions[groupingKey].yesCount++;
            }

            const note = r.Note;
            if (ans === 'No') {
              sessions[groupingKey].notes.push(qText + (note ? ' (' + note + ')' : ''));
            }
          }

          result = Object.values(sessions).map(s => {
            let score = 0;
            if (s.totalQuestions > 0) {
              score = Math.round((s.yesCount / s.totalQuestions) * 100);
            }
            const formattedMonth = ("0" + s.month).slice(-2);
            return {
              date: s.date,
              month: formattedMonth,
              year: s.year,
              indicator: s.indicator,
              name: s.name,
              jobId: s.jobId,
              score: score,
              notes: s.notes.join('<br>')
            };
          });
          break;
        }

        case 'getDashboardData': {
          const [indicator, monthStr] = args;
          if (!monthStr || !indicator) {
            result = {
              monthlyCat: { labels: [], data: [] },
              monthlyDept: { labels: [], data: [] },
              annual: { labels: [], data: [] },
              totalInspections: 0,
              overallCompliance: 0,
              isAllOrNone: false
            };
            break;
          }

          const cacheKey = `${centerId}___${indicator}___${monthStr}`;
          const now = Date.now();

          const cached = dashboardCache.get(cacheKey);
          if (cached && (now - cached.timestamp < DASHBOARD_CACHE_TTL)) {
            result = cached.data;
            break;
          }

          const settings = await getAppSettingsInternal(centerId);
          const isAllOrNone = isIndicatorAllOrNone(settings, indicator);
          const [targetYear, targetMonth] = monthStr.split('-').map(Number);

          const query = await db.execute({
            sql: "SELECT Month, Department, Category, Session_Number, Answer FROM assessment_data WHERE center_id = ? AND Indicator = ? AND Year = ? LIMIT 10000",
            args: [centerId, indicator, targetYear]
          });
          const data = query.rows;

          const catStats: Record<string, { count: number, scoreSum: number }> = {};
          const deptStats: Record<string, { count: number, scoreSum: number }> = {};
          const annualStats: Record<number, { count: number, scoreSum: number }> = {};

          for (let i = 1; i <= 12; i++) {
            annualStats[i] = { count: 0, scoreSum: 0 };
          }

          const annualSessions: Record<string, { month: number, valid: number, yes: number, no: number }> = {};
          const deptSessions: Record<string, { dept: string, valid: number, yes: number, no: number }> = {};
          const catSessions: Record<string, { cat: string, valid: number, yes: number, no: number }> = {};

          for (const row of data) {
            const rMonth = Number(row.Month);
            const rSess = Number(row.Session_Number) || 1;
            const rDept = row.Department ? String(row.Department).trim() : '';
            const rCategory = row.Category ? String(row.Category).trim() : '';
            const rAnswer = row.Answer ? String(row.Answer) : '';

            if (rAnswer !== 'Yes' && rAnswer !== 'No') continue;

            const annKey = `${rMonth}___${rSess}`;
            if (!annualSessions[annKey]) annualSessions[annKey] = { month: rMonth, valid: 0, yes: 0, no: 0 };
            annualSessions[annKey].valid++;
            if (rAnswer === 'Yes') annualSessions[annKey].yes++;
            else annualSessions[annKey].no++;

            if (rMonth === targetMonth) {
              if (rDept) {
                const dKey = `${rDept}___${rSess}`;
                if (!deptSessions[dKey]) deptSessions[dKey] = { dept: rDept, valid: 0, yes: 0, no: 0 };
                deptSessions[dKey].valid++;
                if (rAnswer === 'Yes') deptSessions[dKey].yes++;
                else deptSessions[dKey].no++;
              }
              if (rCategory) {
                const cKey = `${rCategory}___${rSess}`;
                if (!catSessions[cKey]) catSessions[cKey] = { cat: rCategory, valid: 0, yes: 0, no: 0 };
                catSessions[cKey].valid++;
                if (rAnswer === 'Yes') catSessions[cKey].yes++;
                else catSessions[cKey].no++;
              }
            }
          }

          const calcSessionScore = (s: { valid: number, yes: number, no: number }) =>
            isAllOrNone ? (s.no === 0 ? 100 : 0) : (s.yes / s.valid) * 100;

          let globalSessions = 0;
          let globalScoreSum = 0;
          let globalCompliantSessions = 0;

          for (const s of Object.values(annualSessions)) {
            if (s.valid === 0) continue;
            const sScore = calcSessionScore(s);
            if (!annualStats[s.month]) annualStats[s.month] = { count: 0, scoreSum: 0 };
            annualStats[s.month].count++;
            annualStats[s.month].scoreSum += sScore;

            if (s.month === targetMonth) {
              globalSessions++;
              globalScoreSum += sScore;
              if (s.no === 0) globalCompliantSessions++;
            }
          }

          for (const s of Object.values(deptSessions)) {
            if (s.valid === 0) continue;
            if (!deptStats[s.dept]) deptStats[s.dept] = { count: 0, scoreSum: 0 };
            deptStats[s.dept].count++;
            deptStats[s.dept].scoreSum += calcSessionScore(s);
          }

          for (const s of Object.values(catSessions)) {
            if (s.valid === 0) continue;
            if (!catStats[s.cat]) catStats[s.cat] = { count: 0, scoreSum: 0 };
            catStats[s.cat].count++;
            catStats[s.cat].scoreSum += calcSessionScore(s);
          }

          const getChartData = (statsObj: Record<string, { count: number, scoreSum: number }>) => {
            const labels = Object.keys(statsObj);
            const data = labels.map(key => {
              const s = statsObj[key];
              return s.count ? Math.round(s.scoreSum / s.count) : 0;
            });
            return { labels, data };
          };

          const annualLabels = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];
          const annualData: number[] = [];
          for (let i = 1; i <= 12; i++) {
            const s = annualStats[i];
            annualData.push(s.count ? Math.round(s.scoreSum / s.count) : 0);
          }

          result = {
            monthlyCat: getChartData(catStats),
            monthlyDept: getChartData(deptStats),
            annual: { labels: annualLabels, data: annualData },
            totalInspections: globalSessions,
            compliantSessions: isAllOrNone ? globalCompliantSessions : undefined,
            totalSessions: globalSessions,
            isAllOrNone: isAllOrNone,
            overallCompliance: globalSessions ? Math.round(globalScoreSum / globalSessions) : 0
          };

          dashboardCache.set(cacheKey, { data: result, timestamp: now });
          break;
        }

        default:
          throw new Error('Action غير معروف: ' + action);
      }
    }

    if (res.writeHead) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ success: true, data: result }));
    } else {
      res.json?.({ success: true, data: result }) || res.send?.({ success: true, data: result });
    }
  } catch (error: any) {
    console.error("API handler error:", error);
    if (res.writeHead) {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ success: false, error: error.message || error.toString() }));
    } else {
      res.status?.(500).json?.({ success: false, error: error.message }) || res.send?.({ success: false, error: error.toString() });
    }
  }
}
