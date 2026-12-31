/**
 * Attaches Mongoose pre-hooks that block application-level permanent deletion.
 * When { appendOnly: true } is passed, updates/replaces are also blocked so
 * audit logs and quota events remain strictly append-only at the ORM layer.
 *
 * NOTE: Raw MongoDB driver operations (Model.collection.*) and direct database
 * admin access bypass Mongoose hooks; enforce DB-user privilege restrictions in
 * MongoDB Atlas for defense-in-depth.
 */
export function applyNoDeletePolicy(schema, modelName, { appendOnly = false } = {}) {
  const blockDelete = function () {
    const err = new Error(
      `Immutable record policy: permanent deletion of ${modelName} records is prohibited.`
    );
    err.statusCode = 403;
    throw err;
  };

  const blockedDeleteOps = [
    'deleteOne',
    'deleteMany',
    'findOneAndDelete',
    'findByIdAndDelete',
    'remove',
  ];

  for (const op of blockedDeleteOps) {
    schema.pre(op, { document: false, query: true }, blockDelete);
    schema.pre(op, { document: true, query: false }, blockDelete);
  }

  if (appendOnly) {
    const blockUpdate = function () {
      const err = new Error(
        `Immutable record policy: modification of append-only ${modelName} records is prohibited.`
      );
      err.statusCode = 403;
      throw err;
    };

    const blockedUpdateOps = [
      'updateOne',
      'updateMany',
      'findOneAndUpdate',
      'findByIdAndUpdate',
      'replaceOne',
    ];

    for (const op of blockedUpdateOps) {
      schema.pre(op, { document: false, query: true }, blockUpdate);
      schema.pre(op, { document: true, query: false }, blockUpdate);
    }
  }
}
