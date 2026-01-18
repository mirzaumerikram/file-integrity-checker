# Pushing File Integrity Checker to GitHub

## Prerequisites
- Git installed on your system
- GitHub account created
- Git configured with your credentials

## Step 1: Initialize Git Repository

Open PowerShell or Command Prompt in the project directory:

```powershell
cd C:\Users\mzees\.gemini\antigravity\scratch\file-integrity-checker
git init
```

## Step 2: Configure Git (First Time Only)

```powershell
git config --global user.name "Your Name"
git config --global user.email "your.email@example.com"
```

## Step 3: Add All Files

```powershell
git add .
```

## Step 4: Create Initial Commit

```powershell
git commit -m "Initial commit: File Integrity Checker - Information Security Project"
```

## Step 5: Create GitHub Repository

1. Go to https://github.com
2. Click the **"+"** icon (top right) → **"New repository"**
3. Repository name: `file-integrity-checker`
4. Description: `File Integrity Monitoring system for Information Security semester project`
5. Choose **Public** or **Private**
6. **DO NOT** check "Initialize with README" (we already have one)
7. Click **"Create repository"**

## Step 6: Link to GitHub and Push

GitHub will show you commands. Use these:

```powershell
git remote add origin https://github.com/YOUR_USERNAME/file-integrity-checker.git
git branch -M main
git push -u origin main
```

Replace `YOUR_USERNAME` with your actual GitHub username.

## Step 7: Verify

Go to your GitHub repository URL:
`https://github.com/YOUR_USERNAME/file-integrity-checker`

You should see all your files!

---

## Future Updates

After making changes to your code:

```powershell
git add .
git commit -m "Description of changes"
git push
```

---

## What Gets Uploaded

✅ **Included:**
- All source code (`src/`)
- Tests (`tests/`)
- Documentation (`README.md`, `DEMO_SCRIPT.md`)
- Configuration (`config.yaml`, `requirements.txt`)
- Empty data directories (with `.gitkeep` files)

❌ **Excluded (via .gitignore):**
- Python cache files (`__pycache__/`)
- Virtual environments
- Generated baselines and logs
- IDE settings

---

## Troubleshooting

**Error: "remote origin already exists"**
```powershell
git remote remove origin
git remote add origin https://github.com/YOUR_USERNAME/file-integrity-checker.git
```

**Error: "Permission denied"**
- You may need to authenticate with GitHub
- Use GitHub Desktop or set up SSH keys
- Or use Personal Access Token instead of password

---

## Quick Commands Reference

```powershell
# Check status
git status

# View commit history
git log --oneline

# See what changed
git diff

# Undo changes (before commit)
git checkout -- filename

# Create new branch
git checkout -b feature-name
```

---

Your project is now ready to push to GitHub! 🚀
