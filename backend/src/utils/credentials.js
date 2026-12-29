import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[\W_]).{8,}$/;

function findCredentialFilePath() {
  const candidatePaths = [
    process.env.CREDENTIAL_FILE_PATH,
    path.join(process.cwd(), 'Credential data.txt'),
    path.join(process.cwd(), 'backend', 'Credential data.txt'),
    path.resolve(__dirname, '../../Credential data.txt'),
    path.resolve(__dirname, '../../../Credential data.txt'),
  ].filter(Boolean);
  return candidatePaths.find((p) => fs.existsSync(p)) || null;
}

/**
 * Checks whether a person is listed in the server-side Credential data.txt file.
 * Never exposes the credential list or file contents to callers.
 */
export function checkCredential(name) {
  try {
    const credPath = findCredentialFilePath();
    if (!credPath) {
      console.warn('Official credential file not found on server');
      return null;
    }

    const fileContent = fs.readFileSync(credPath, 'utf8');
    const lines = fileContent.split(/\r?\n/);
    const cleanName = (name || '').trim().toLowerCase();
    if (!cleanName) return null;

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;

      // Expected format: Name | Position | Role | EmployeeID
      const parts = line.split('|').map((p) => p.trim());
      if (parts.length >= 3) {
        const [fileLocName, fileLocPos, fileLocRole, fileLocEmpId] = parts;
        if (fileLocName.toLowerCase() === cleanName) {
          return {
            name: fileLocName,
            position: fileLocPos,
            role: fileLocRole,
            employeeId: fileLocEmpId || null,
          };
        }
      }
    }
  } catch (err) {
    console.error('Error verifying personnel eligibility:', err.message);
  }
  return null;
}
