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
    <div className="studio-page">
      <div style={{ marginBottom: 20 }}>
        <h1 style={{ margin: '0 0 4px', fontSize: '1.45rem', fontWeight: 650 }}>
          Import Cloud Snapshot
        </h1>
        <p style={{ margin: 0, fontSize: '0.88rem', color: 'var(--ink-muted)' }}>
          Drop an `aws iam get-account-authorization-details` export or `terraform show -json` plan
        </p>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))',
          gap: 18,
        }}
      >
        <div className="surface-box">
          <div style={{ fontWeight: 600, fontSize: '0.9rem', marginBottom: 12 }}>
            Snapshot File
          </div>
          <input
            type="text"
            className="input"
            style={{ width: '100%', marginBottom: 12 }}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Snapshot label"
          />
          <label
            style={{
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              gap: 8,
              padding: '38px 18px',
              borderRadius: 12,
              border: '1px dashed var(--line)',
              background: 'var(--canvas)',
              cursor: 'pointer',
              textAlign: 'center',
            }}
          >
            <Upload size={20} color="var(--accent)" />
            <span style={{ fontWeight: 550, fontSize: '0.88rem' }}>
              Choose `.json` IAM or Terraform Plan file
            </span>
            <span style={{ fontSize: '0.76rem', color: 'var(--ink-faint)' }}>
              Evaluated deterministically offline · Max 15 MB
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

        <div className="surface-box">
          <div style={{ fontWeight: 600, fontSize: '0.9rem', marginBottom: 10 }}>
            Paste JSON Payload
          </div>
          <textarea
            className="textarea mono"
            rows={13}
            style={{ width: '100%', fontSize: '0.77rem', marginBottom: 12 }}
            value={jsonText}
            onChange={(e) => setJsonText(e.target.value)}
            aria-label="Snapshot JSON"
          />
          <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <button
              type="button"
              className="btn btn-accent"
              disabled={busy}
              onClick={() => void handlePaste()}
            >
              Solve Attack Graph
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
