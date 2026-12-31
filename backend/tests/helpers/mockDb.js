import mongoose from 'mongoose';
import User from '../../src/models/User.js';
import Case from '../../src/models/Case.js';
import Evidence from '../../src/models/Evidence.js';
import AccessLog from '../../src/models/AccessLog.js';

function getNestedValue(obj, field) {
  return field.split('.').reduce((acc, part) => (acc == null ? undefined : acc[part]), obj);
}

function matchesCondition(value, cond) {
  if (cond && typeof cond === 'object' && !Array.isArray(cond) && !(cond instanceof Date) && !(cond instanceof mongoose.Types.ObjectId)) {
    if ('$in' in cond) {
      return cond.$in.some((item) => String(item) === String(value));
    }
    if ('$exists' in cond) {
      return (value !== undefined) === Boolean(cond.$exists);
    }
    if ('$ne' in cond) {
      return String(value) !== String(cond.$ne);
    }
    if ('$gte' in cond || '$lt' in cond) {
      const ts = value instanceof Date ? value.getTime() : new Date(value).getTime();
      if ('$gte' in cond && ts < new Date(cond.$gte).getTime()) return false;
      if ('$lt' in cond && ts >= new Date(cond.$lt).getTime()) return false;
      return true;
    }
    if ('$regex' in cond) {
      const flags = cond.$options || '';
      const re = new RegExp(cond.$regex, flags);
      if (Array.isArray(value)) return value.some((v) => re.test(String(v)));
      return re.test(String(value ?? ''));
    }
  }

  if (Array.isArray(value)) {
    return value.some((item) => String(item) === String(cond));
  }
  if (value instanceof mongoose.Types.ObjectId || cond instanceof mongoose.Types.ObjectId) {
    return String(value) === String(cond);
  }
  return value === cond;
}

function matchesQuery(doc, query = {}) {
  for (const [key, cond] of Object.entries(query)) {
    if (key === '$or' && Array.isArray(cond)) {
      if (!cond.some((sub) => matchesQuery(doc, sub))) return false;
      continue;
    }
    const val = getNestedValue(doc, key);
    if (!matchesCondition(val, cond)) return false;
  }
  return true;
}

function projectFields(doc, projection) {
  if (!projection) return doc;
  const fields = typeof projection === 'string' ? projection.split(/\s+/).filter(Boolean) : Object.keys(projection);
  if (fields.length === 0) return doc;
  const out = { _id: doc._id };
  for (const f of fields) {
    if (f in doc) out[f] = doc[f];
  }
  return out;
}

function wrapDoc(store, raw, collectionResolvers) {
  const doc = { ...raw };
  Object.defineProperty(doc, 'save', {
    enumerable: false,
    configurable: true,
    value: async () => {
      doc.updatedAt = new Date();
      const idx = store.findIndex((item) => String(item._id) === String(doc._id));
      const plain = { ...doc };
      if (idx >= 0) store[idx] = plain;
      else store.push(plain);
      return doc;
    },
  });
  Object.defineProperty(doc, 'toObject', {
    enumerable: false,
    configurable: true,
    value: () => ({ ...doc }),
  });
  return doc;
}

class MockQuery {
  constructor(items, { single = false, projection = null, resolvers = {} } = {}) {
    this._items = items;
    this._single = single;
    this._projection = projection;
    this._resolvers = resolvers;
    this._populates = [];
    this._sortSpec = null;
  }

  populate(path, select) {
    this._populates.push({ path, select });
    return this;
  }

  select(sel) {
    this._projection = sel;
    return this;
  }

  sort(spec) {
    this._sortSpec = spec;
    return this;
  }

  lean() {
    return this;
  }

  async exec() {
    let result = this._items.map((d) => d);
    if (this._sortSpec) {
      const entries = Object.entries(this._sortSpec);
      result = [...result].sort((a, b) => {
        for (const [k, dir] of entries) {
          const av = a[k] instanceof Date ? a[k].getTime() : a[k];
          const bv = b[k] instanceof Date ? b[k].getTime() : b[k];
          if (av < bv) return -1 * dir;
          if (av > bv) return 1 * dir;
        }
        return 0;
      });
    }

    for (const pop of this._populates) {
      const resolver = this._resolvers[pop.path];
      if (!resolver) continue;
      for (const doc of result) {
        if (doc[pop.path]) {
          const refDoc = resolver(doc[pop.path]);
          if (refDoc) {
            doc[pop.path] = projectFields({ ...refDoc }, pop.select);
          }
        }
      }
    }

    if (this._projection) {
      result = result.map((d) => {
        const projected = projectFields(d, this._projection);
        if (typeof d.toObject === 'function') {
          Object.defineProperty(projected, 'toObject', {
            enumerable: false,
            configurable: true,
            value: () => ({ ...projected }),
          });
        }
        if (typeof d.save === 'function') {
          Object.defineProperty(projected, 'save', {
            enumerable: false,
            configurable: true,
            value: d.save,
          });
        }
        return projected;
      });
    }
    if (this._single) {
      return result[0] || null;
    }
    return result;
  }

  then(resolve, reject) {
    return this.exec().then(resolve, reject);
  }
}

export function installInMemoryMongoose() {
  const stores = {
    users: [],
    cases: [],
    evidences: [],
    accesslogs: [],
  };

  const resolvers = {
    uploadedBy: (id) => stores.users.find((u) => String(u._id) === String(id)) || null,
    userId: (id) => stores.users.find((u) => String(u._id) === String(id)) || null,
    evidenceId: (id) => stores.evidences.find((e) => String(e._id) === String(id)) || null,
  };

  const models = [
    { Model: User, store: stores.users },
    { Model: Case, store: stores.cases },
    { Model: Evidence, store: stores.evidences },
    { Model: AccessLog, store: stores.accesslogs },
  ];

  const originals = [];

  for (const { Model, store } of models) {
    const saved = {};
    for (const method of ['find', 'findOne', 'findById', 'create', 'countDocuments', 'findByIdAndUpdate', 'findOneAndUpdate', 'updateOne']) {
      saved[method] = Model[method];
    }
    originals.push({ Model, saved });

    Model.find = (query = {}, projection = null) => {
      const matched = store.filter((d) => matchesQuery(d, query)).map((d) => wrapDoc(store, d, resolvers));
      return new MockQuery(matched, { single: false, projection, resolvers });
    };

    Model.findOne = (query = {}, projection = null) => {
      const found = store.find((d) => matchesQuery(d, query));
      const list = found ? [wrapDoc(store, found, resolvers)] : [];
      return new MockQuery(list, { single: true, projection, resolvers });
    };

    Model.findById = (id, projection = null) => {
      const found = store.find((d) => String(d._id) === String(id));
      const list = found ? [wrapDoc(store, found, resolvers)] : [];
      return new MockQuery(list, { single: true, projection, resolvers });
    };

    Model.create = async (data) => {
      const now = new Date();
      const rec = {
        _id: data._id || new mongoose.Types.ObjectId(),
        createdAt: data.createdAt || now,
        updatedAt: data.updatedAt || now,
        ...data,
      };
      if (Model === Case && !rec.allottedTo) rec.allottedTo = [];
      if (Model === Case && !rec.folders) rec.folders = [];
      if (Model === Case && !rec.status) rec.status = 'Pending';
      if (Model === Evidence && !rec.status) rec.status = 'pending';
      store.push(rec);
      return wrapDoc(store, rec, resolvers);
    };

    Model.countDocuments = async (query = {}) => {
      return store.filter((d) => matchesQuery(d, query)).length;
    };

    Model.findByIdAndUpdate = async (id, update = {}, options = {}) => {
      const idx = store.findIndex((d) => String(d._id) === String(id));
      if (idx < 0) return null;
      const updated = { ...store[idx], ...(update.$set || update), updatedAt: new Date() };
      store[idx] = updated;
      const wrapped = wrapDoc(store, updated, resolvers);
      if (!options.select) return wrapped;
      const projected = projectFields(wrapped, options.select);
      Object.defineProperty(projected, 'toObject', {
        enumerable: false,
        configurable: true,
        value: () => ({ ...projected }),
      });
      return projected;
    };

    Model.findOneAndUpdate = async (query = {}, update = {}, options = {}) => {
      const idx = store.findIndex((d) => matchesQuery(d, query));
      if (idx < 0) return null;
      const updated = { ...store[idx], ...(update.$set || update), updatedAt: new Date() };
      store[idx] = updated;
      const wrapped = wrapDoc(store, updated, resolvers);
      if (!options.select) return wrapped;
      const projected = projectFields(wrapped, options.select);
      Object.defineProperty(projected, 'toObject', {
        enumerable: false,
        configurable: true,
        value: () => ({ ...projected }),
      });
      return projected;
    };

    Model.updateOne = async (query = {}, update = {}) => {
      const idx = store.findIndex((d) => matchesQuery(d, query));
      if (idx < 0) return { matchedCount: 0, modifiedCount: 0 };
      store[idx] = { ...store[idx], ...(update.$set || update), updatedAt: new Date() };
      return { matchedCount: 1, modifiedCount: 1 };
    };
  }

  return {
    stores,
    reset() {
      stores.users.length = 0;
      stores.cases.length = 0;
      stores.evidences.length = 0;
      stores.accesslogs.length = 0;
    },
    restore() {
      for (const { Model, saved } of originals) {
        for (const [k, fn] of Object.entries(saved)) {
          Model[k] = fn;
        }
      }
    },
  };
}
