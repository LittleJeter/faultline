import { useState } from 'react';
import { Upload } from 'lucide-react';
import { api } from '../api/client';

interface ImportPageProps {
  onImported: () => void;
  onNotify: (msg: string) => void;
}

const SAMPLE_IAM_EXPORT = JSON.stringify(
  {
    UserDetailList: [
      {
        UserName: 'staging-deployer',
        Arn: 'arn:aws:iam::555566667777:user/staging-deployer',
        UserPolicyList: [
          {
            PolicyName: 'broad-iam',
            PolicyDocument: {
              Version: '2012-10-17',
              Statement: [
                {
                  Effect: 'Allow',
                  Action: ['iam:UpdateAssumeRolePolicy', 'sts:AssumeRole'],
                  Resource: '*',
                },
              ],
            },
          },
        ],
      },
    ],
    RoleDetailList: [
      {
        RoleName: 'ProdRootAdmin',
        Arn: 'arn:aws:iam::555566667777:role/ProdRootAdmin',
        AssumeRolePolicyDocument: {
          Statement: [
            {
              Effect: 'Allow',
              Principal: { Service: 'ec2.amazonaws.com' },
              Action: 'sts:AssumeRole',
            },
          ],
        },
        AttachedManagedPolicies: [
          {
            PolicyName: 'AdministratorAccess',
            PolicyArn: 'arn:aws:iam::aws:policy/AdministratorAccess',
          },
        ],
      },
    ],
    GroupDetailList: [],
    Policies: [],
  },
  null,
  2,
);

export function ImportPage({ onImported, onNotify }: ImportPageProps) {
  const [name, setName] = useState('Staging Audit Export');
  const [jsonText, setJsonText] = useState(SAMPLE_IAM_EXPORT);
  const [busy, setBusy] = useState(false);

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    try {
      await api.uploadSnapshot(name || file.name, file);
      onNotify(`Analyzed ${file.name}`);
      onImported();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setBusy(false);
      e.target.value = '';
    }
  };

  const handlePaste = async () => {
    setBusy(true);
    try {
      const doc = JSON.parse(jsonText);
      await api.importJson(name || 'Custom Snapshot', doc);
      onNotify(`Analyzed ${name}`);
      onImported();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Invalid JSON');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Import Snapshot</h1>
          <p className="page-subtitle">
            Analyze `aws iam get-account-authorization-details` JSON or `terraform show -json` plans
          </p>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2 className="section-title">Upload Snapshot File</h2>
          <div style={{ marginBottom: 12 }}>
            <label style={{ display: 'block', fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: 6 }}>
              Environment Label
            </label>
            <input
              type="text"
              className="input"
              style={{ width: '100%' }}
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>

          <label
            style={{
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              gap: 8,
              padding: '32px 18px',
              borderRadius: 14,
              border: '1px dashed var(--border-hairline)',
              background: 'var(--bg-window)',
              cursor: 'pointer',
              textAlign: 'center',
            }}
          >
            <Upload size={22} color="var(--accent)" />
            <span style={{ fontWeight: 500, fontSize: '0.9rem' }}>
              Select AWS IAM or Terraform Plan JSON
            </span>
            <span style={{ fontSize: '0.78rem', color: 'var(--text-tertiary)' }}>
              Evaluated locally · Up to 15 MB
            </span>
            <input
              type="file"
              accept=".json"
              onChange={(e) => void handleFile(e)}
              disabled={busy}
              style={{ display: 'none' }}
            />
          </label>
        </div>

        <div className="card">
          <h2 className="section-title">Paste JSON Document</h2>
          <textarea
            className="textarea mono"
            rows={14}
            style={{ width: '100%', fontSize: '0.78rem', marginBottom: 12 }}
            value={jsonText}
            onChange={(e) => setJsonText(e.target.value)}
            aria-label="Snapshot JSON"
          />
          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void handlePaste()}
            >
              Analyze Snapshot
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
