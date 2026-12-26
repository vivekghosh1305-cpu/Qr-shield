import 'package:path/path.dart' as p;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:sqflite/sqflite.dart';

import '../../shared/models/scan_history_entry.dart';

const String _historyEnabledPrefKey = 'qrshield_save_history_enabled';

/// Abstract storage interface enabling pure in-memory widget/unit tests.
abstract class ScanHistoryRepository {
  Future<bool> isHistoryEnabled();
  Future<void> setHistoryEnabled(bool enabled);
  Future<List<ScanHistoryEntry>> listEntries();
  Future<ScanHistoryEntry> saveEntry(ScanHistoryEntry entry);
  Future<void> deleteEntry(int id);
  Future<void> clearAll();
}

/// On-device SQLite implementation of [ScanHistoryRepository] (Block 11).
///
/// Schema: `scan_history` table storing minimal metadata and exact raw text.
/// No account IDs, GPS locations, or cloud sync exist.
class SqliteScanHistoryRepository implements ScanHistoryRepository {
  SqliteScanHistoryRepository({this._dbName = 'qrshield_history.db'});

  final String _dbName;
  Database? _database;

  Future<Database> _getDb() async {
    final existing = _database;
    if (existing != null) {
      return existing;
    }

    final databasesPath = await getDatabasesPath();
    final fullPath = p.join(databasesPath, _dbName);
    final db = await openDatabase(
      fullPath,
      version: 1,
      onCreate: (db, version) async {
        await db.execute('''
          CREATE TABLE scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            raw_payload TEXT NOT NULL,
            payload_type TEXT NOT NULL,
            type_label TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            risk_label TEXT NOT NULL,
            source TEXT NOT NULL,
            scanned_at TEXT NOT NULL
          )
        ''');
        await db.execute(
          'CREATE INDEX idx_scan_history_scanned_at ON scan_history(scanned_at DESC)',
        );
      },
    );
    _database = db;
    return db;
  }

  @override
  Future<bool> isHistoryEnabled() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_historyEnabledPrefKey) ?? true;
  }

  @override
  Future<void> setHistoryEnabled(bool enabled) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_historyEnabledPrefKey, enabled);
  }

  @override
  Future<List<ScanHistoryEntry>> listEntries() async {
    final db = await _getDb();
    final rows = await db.query(
      'scan_history',
      orderBy: 'scanned_at DESC, id DESC',
      limit: 200,
    );
    return rows.map(ScanHistoryEntry.fromMap).toList();
  }

  @override
  Future<ScanHistoryEntry> saveEntry(ScanHistoryEntry entry) async {
    final db = await _getDb();
    final insertedId = await db.insert('scan_history', entry.toMap());
    return ScanHistoryEntry(
      id: insertedId,
      rawPayload: entry.rawPayload,
      payloadType: entry.payloadType,
      typeLabel: entry.typeLabel,
      riskLevel: entry.riskLevel,
      riskLabel: entry.riskLabel,
      source: entry.source,
      scannedAt: entry.scannedAt,
    );
  }

  @override
  Future<void> deleteEntry(int id) async {
    final db = await _getDb();
    await db.delete('scan_history', where: 'id = ?', whereArgs: <Object>[id]);
  }

  @override
  Future<void> clearAll() async {
    final db = await _getDb();
    await db.delete('scan_history');
  }
}

/// Deterministic in-memory repository for unit and widget tests.
class InMemoryScanHistoryRepository implements ScanHistoryRepository {
  bool _enabled = true;
  int _nextId = 1;
  final List<ScanHistoryEntry> _entries = <ScanHistoryEntry>[];

  @override
  Future<bool> isHistoryEnabled() async => _enabled;

  @override
  Future<void> setHistoryEnabled(bool enabled) async {
    _enabled = enabled;
  }

  @override
  Future<List<ScanHistoryEntry>> listEntries() async {
    return List<ScanHistoryEntry>.unmodifiable(_entries.reversed);
  }

  @override
  Future<ScanHistoryEntry> saveEntry(ScanHistoryEntry entry) async {
    final saved = ScanHistoryEntry(
      id: _nextId++,
      rawPayload: entry.rawPayload,
      payloadType: entry.payloadType,
      typeLabel: entry.typeLabel,
      riskLevel: entry.riskLevel,
      riskLabel: entry.riskLabel,
      source: entry.source,
      scannedAt: entry.scannedAt,
    );
    _entries.add(saved);
    return saved;
  }

  @override
  Future<void> deleteEntry(int id) async {
    _entries.removeWhere((item) => item.id == id);
  }

  @override
  Future<void> clearAll() async {
    _entries.clear();
  }
}
