"""
app.py â€” SecureShare: Org-Scoped Encrypted File Sharing

Security model:
  - AES-256-CBC chunk-based (O(1) RAM) file encryption
  - RSA-2048/OAEP to wrap per-file AES keys per recipient
  - RSA-2048/PSS + SHA-256 digital signatures (mandatory on download)
  - Organization-scoped: only same-org members can share files
  - Admin approval workflow
  - Encrypted private key storage (PBKDF2 + AES-256)
  - Audit logging for all sensitive actions
  - Rate limiting on auth endpoints
"""

import io
import os
import uuid
import logging
import secrets
from datetime import datetime, timedelta

from flask import (Flask, render_template, request, redirect, url_for,
                   flash, session, send_file, jsonify, abort, after_this_request)
from werkzeug.utils import secure_filename
from flask_wtf.csrf import CSRFProtect
import bcrypt

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from database import db, init_db
from models import (User, File, FileShare, LoginLog, PasswordReset,
                    VerificationLog, Organization, OrgRequest, AuditLog)
from config import Config
from crypto_utils import CryptoUtils
from otp_utils import (set_otp, verify_otp as _verify_otp, can_resend,
                       create_otp_for_session, verify_otp_from_session,
                       can_resend_session)

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config.from_object(Config)

init_db(app)
csrf = CSRFProtect(app)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _wants_json() -> bool:
    best = request.accept_mimetypes.best_match(['application/json', 'text/html'])
    return best == 'application/json'


def _safe_remove(path: str | None) -> None:
    if path:
        try:
            os.remove(path)
        except OSError:
            pass


def _audit(actor_id, action: str, target_id=None, details: str = None,
           org_id: int = None):
    """Write an immutable audit log entry tagged to an organization."""
    # If org_id not supplied, try to infer it from the actor
    if org_id is None and actor_id is not None:
        try:
            actor = db.session.get(User, actor_id)
            if actor:
                org_id = actor.organization_id
        except Exception:
            pass
    try:
        log = AuditLog(actor_id=actor_id, action=action,
                       target_id=target_id, details=details, org_id=org_id)
        db.session.add(log)
        db.session.commit()
    except Exception as exc:
        logger.error("Audit log write failed: %s", exc)


def _require_login() -> User | None:
    """Return the logged-in User, or None."""
    uid = session.get('user_id')
    if not uid:
        return None
    return db.session.get(User, uid)


def _require_approved(user: User) -> bool:
    """User must be approved to perform file operations."""
    return bool(user and user.is_approved)


def _org_members(user: User) -> list[User]:
    """Return all approved org-members (excluding *user*) in the same org."""
    if not user.organization_id:
        return []
    return User.query.filter(
        User.id != user.id,
        User.organization_id == user.organization_id,
        User.is_approved == True
    ).order_by(User.username).all()


def _lookup_user(uid: int) -> User | None:
    return db.session.get(User, uid)


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------

@app.cli.command("create-admin")
def create_admin():
    username = input("Enter admin username: ")
    password = input("Enter admin password: ")

    if User.query.filter_by(username=username).first():
        print("User already exists.")
        return

    private_pem, public_pem = CryptoUtils.generate_key_pair()
    password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    new_user = User(
        username=username,
        password_hash=password_hash,
        public_key=public_pem.decode('utf-8'),
        private_key=CryptoUtils.encrypt_private_key(private_pem, password),
        is_admin=True,
        is_approved=True,
        role='admin'
    )
    db.session.add(new_user)
    db.session.commit()
    print(f"Admin '{username}' created (id={new_user.id}).")


# ---------------------------------------------------------------------------
# Index
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    if 'user_id' in session:
        user = db.session.get(User, session['user_id'])
        if user and user.is_admin:
            return redirect(url_for('admin_dashboard'))
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


# ---------------------------------------------------------------------------
# REGISTRATION
# ---------------------------------------------------------------------------

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("10 per hour")
def register():
    from email_utils import send_otp_email
    orgs = Organization.query.order_by(Organization.org_name).all()

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email    = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        reg_type = request.form.get('reg_type', 'standalone')

        if not username or not password or not email:
            flash('All fields are required.', 'warning')
            return redirect(url_for('register'))

        if '@' not in email or '.' not in email.split('@')[-1]:
            flash('Please enter a valid email address.', 'warning')
            return redirect(url_for('register'))

        if len(password) < 8:
            flash('Password must be at least 8 characters.', 'danger')
            return redirect(url_for('register'))

        if User.query.filter_by(username=username).first():
            flash('Username already taken.', 'warning')
            return redirect(url_for('register'))

        if User.query.filter_by(email=email).first():
            flash('Email address already registered.', 'warning')
            return redirect(url_for('register'))

        # â”€â”€ Org intent â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        org_intent = None
        if reg_type == 'create_org':
            new_org_name = request.form.get('new_org_name', '').strip()
            if not new_org_name:
                flash('Enter an organization name.', 'warning')
                return redirect(url_for('register'))
            if Organization.query.filter_by(org_name=new_org_name).first():
                flash(f'Organization "{new_org_name}" already exists.', 'warning')
                return redirect(url_for('register'))
            org_intent = {'type': 'create_org', 'org_name': new_org_name}

        elif reg_type == 'join_org':
            join_org_id = request.form.get('join_org_id', '').strip()
            if not join_org_id:
                flash('Please select an organization.', 'warning')
                return redirect(url_for('register'))
            target_org = db.session.get(Organization, int(join_org_id))
            if not target_org:
                flash('Organization not found.', 'danger')
                return redirect(url_for('register'))
            org_intent = {'type': 'join_org', 'org_id': target_org.id,
                          'org_name': target_org.org_name}

        # â”€â”€ Generate RSA keys immediately â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        try:
            private_pem, public_pem = CryptoUtils.generate_key_pair()
            encrypted_priv = CryptoUtils.encrypt_private_key(private_pem, password)
        except Exception as exc:
            logger.error("Key generation failed: %s", exc)
            flash('Key generation failed. Try again.', 'danger')
            return redirect(url_for('register'))

        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

        # â”€â”€ Generate OTP (session-only, nothing saved to DB yet) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        otp_data = create_otp_for_session()
        ok, err = send_otp_email(email, otp_data['otp_plain'], purpose='register')

        if not ok:
            logger.error("OTP email failed for '%s': %s", username, err)
            flash(
                f'â›” Registration failed: could not send verification email. '
                f'{err} Please check your email address and try again.',
                'danger'
            )
            return redirect(url_for('register'))

        # â”€â”€ Store everything in session â€” DB stays clean â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        session['pending_registration'] = {
            'username':       username,
            'email':          email,
            'password_hash':  password_hash,
            'public_key':     public_pem.decode('utf-8'),
            'private_key':    encrypted_priv,
            'reg_type':       reg_type,
            'org_intent':     org_intent,
            'otp_hash':       otp_data['otp_hash'],
            'otp_expiry':     otp_data['otp_expiry'],
            'otp_attempts':   0,
            'otp_last_sent':  otp_data['otp_last_sent'],
        }
        logger.info("Pending registration stored in session for '%s'", username)
        flash('ðŸ“§ A 6-digit OTP has been sent to your email. Please verify to activate your account.', 'info')
        return redirect(url_for('verify_otp'))

    return render_template('register.html', orgs=orgs)


# ---------------------------------------------------------------------------
# OTP VERIFICATION
# ---------------------------------------------------------------------------

@app.route('/verify-otp', methods=['GET', 'POST'])
@limiter.limit("20 per hour")
def verify_otp():
    pending = session.get('pending_registration')
    if not pending:
        flash('Session expired. Please register again.', 'warning')
        return redirect(url_for('register'))

    email = pending['email']

    if request.method == 'POST':
        input_otp = request.form.get('otp', '').strip()

        if not input_otp or not input_otp.isdigit() or len(input_otp) != 6:
            flash('âš ï¸ Please enter the 6-digit OTP exactly as received.', 'warning')
            return render_template('verify_otp.html', email=email)

        success, message, new_attempts = verify_otp_from_session(
            pending['otp_hash'],
            pending['otp_expiry'],
            pending['otp_attempts'],
            input_otp,
        )
        pending['otp_attempts'] = new_attempts
        session['pending_registration'] = pending   # write back

        if not success:
            # If locked out, clear session and force re-registration
            if new_attempts >= Config.MAX_OTP_ATTEMPTS:
                session.pop('pending_registration', None)
                flash(message + ' Please register again.', 'danger')
                return redirect(url_for('register'))
            flash(message, 'danger')
            return render_template('verify_otp.html', email=email)

        # â”€â”€ OTP verified â€” NOW create the user in the database â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        new_user = User(
            username=pending['username'],
            email=pending['email'],
            email_verified=True,
            password_hash=pending['password_hash'],
            public_key=pending['public_key'],
            private_key=pending['private_key'],
            is_approved=True if pending.get('reg_type') == 'standalone' else False,
        )
        db.session.add(new_user)
        db.session.flush()
        org_intent = pending.get('org_intent')
        if org_intent:
            if org_intent['type'] == 'create_org':
                org_name = org_intent['org_name']
                new_org = Organization(org_name=org_name, created_by=new_user.id)
                db.session.add(new_org)
                db.session.flush()
                new_user.organization_id = new_org.id
                new_user.is_approved = True
                new_user.is_admin = True
                new_user.role = 'admin'
                _audit(new_user.id, 'ORG_CREATED', target_id=new_org.id,
                       details=f'org={org_name}')

            elif org_intent['type'] == 'join_org':
                req = OrgRequest(user_id=new_user.id,
                                 organization_id=org_intent['org_id'],
                                 status='pending')
                db.session.add(req)
        db.session.commit()
        _audit(new_user.id, 'ACCOUNT_REGISTERED',
               details=f"reg_type={pending['reg_type']}")
        logger.info("User created after OTP verification: %s (id=%d)",
                    new_user.username, new_user.id)

        session.pop('pending_registration', None)
        flash(message + ' You can now log in.', 'success')
        return redirect(url_for('login'))

    return render_template('verify_otp.html', email=email)


# ---------------------------------------------------------------------------
# RESEND OTP
# ---------------------------------------------------------------------------

@app.route('/resend-otp', methods=['POST'])
@limiter.limit("5 per hour")
def resend_otp():
    from email_utils import send_otp_email

    pending = session.get('pending_registration')
    if not pending:
        flash('Session expired. Please register again.', 'warning')
        return redirect(url_for('register'))

    email = pending.get('email')
    if not email:
        flash('No email address on record. Please re-register.', 'danger')
        return redirect(url_for('register'))

    # â”€â”€ 60-second cooldown â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    allowed, seconds_left = can_resend_session(pending.get('otp_last_sent'))
    if not allowed:
        flash(f'â³ Please wait {seconds_left} seconds before requesting a new OTP.', 'warning')
        return redirect(url_for('verify_otp'))

    otp_data = create_otp_for_session()
    ok, err = send_otp_email(email, otp_data['otp_plain'], purpose='register')

    if not ok:
        logger.error("OTP resend failed for '%s': %s", pending.get('username'), err)
        flash(f'â›” Failed to send OTP email: {err}', 'danger')
        return redirect(url_for('verify_otp'))

    # Update session with new OTP data
    pending['otp_hash']      = otp_data['otp_hash']
    pending['otp_expiry']    = otp_data['otp_expiry']
    pending['otp_attempts']  = 0
    pending['otp_last_sent'] = otp_data['otp_last_sent']
    session['pending_registration'] = pending

    logger.info("OTP resent for pending user '%s'", pending.get('username'))
    flash('ðŸ“§ A new OTP has been sent to your email.', 'info')
    return redirect(url_for('verify_otp'))


# ---------------------------------------------------------------------------
# LOGIN (single step â€” password only)
# ---------------------------------------------------------------------------

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login():
    orgs = Organization.query.order_by(Organization.org_name).all()

    if request.method == 'POST':
        username   = request.form.get('username', '').strip()
        password   = request.form.get('password', '')
        login_type = request.form.get('login_type', 'individual')  # 'individual' | 'org'
        org_id_str = request.form.get('org_id', '').strip()

        user = User.query.filter_by(username=username).first()

        if user and user.is_locked():
            flash('Account temporarily locked. Try again later.', 'danger')
            _audit(user.id, 'LOGIN_BLOCKED', details='Account locked')
            return render_template('login.html', orgs=orgs)

        if user and bcrypt.checkpw(password.encode(), user.password_hash.encode()):

            # â”€â”€ Login-type validation â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
            if login_type == 'org':
                if not org_id_str:
                    flash('Please select an organization to log in as an org member.', 'warning')
                    return render_template('login.html', orgs=orgs)
                try:
                    selected_org_id = int(org_id_str)
                except ValueError:
                    flash('Invalid organization selection.', 'danger')
                    return render_template('login.html', orgs=orgs)
                if user.organization_id != selected_org_id:
                    _audit(user.id, 'LOGIN_TYPE_MISMATCH',
                           details=f'Org login but user.org={user.organization_id}, selected={selected_org_id}')
                    flash('You are not a member of the selected organization.', 'danger')
                    log = LoginLog(user_id=user.id,
                                   ip_address=request.remote_addr, success=False,
                                   note='Org mismatch')
                    db.session.add(log)
                    db.session.commit()
                    return render_template('login.html', orgs=orgs)

            else:  # individual
                if user.organization_id:
                    _audit(user.id, 'LOGIN_TYPE_MISMATCH',
                           details='Individual login but user belongs to an org')
                    flash('Your account belongs to an organization. Please select "Organization" to log in.', 'warning')
                    log = LoginLog(user_id=user.id,
                                   ip_address=request.remote_addr, success=False,
                                   note='Should use org login')
                    db.session.add(log)
                    db.session.commit()
                    return render_template('login.html', orgs=orgs)

            # â”€â”€ Credentials OK + type matches â€” create session â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
            user.failed_login_attempts = 0
            db.session.commit()

            session.permanent = True
            session['user_id']  = user.id
            session['username'] = user.username
            session['is_admin'] = user.is_admin
            session['p_key']    = password

            log = LoginLog(user_id=user.id,
                           ip_address=request.remote_addr, success=True)
            db.session.add(log)
            _audit(user.id, 'LOGIN_SUCCESS',
                   details=f'IP={request.remote_addr}, type={login_type}')
            db.session.commit()

            logger.info("User logged in: %s (type=%s)", user.username, login_type)
            return redirect(url_for('admin_dashboard' if user.is_admin
                                    else 'dashboard'))

        # â”€â”€ Failed password â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        if user:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= Config.MAX_LOGIN_ATTEMPTS:
                user.account_locked_until = (datetime.now()
                                             + timedelta(minutes=15))
                _audit(user.id, 'ACCOUNT_LOCKED',
                       details='Too many failed attempts')
                flash('Account locked for 15 minutes.', 'danger')
            else:
                flash('Invalid username or password.', 'danger')
            log = LoginLog(user_id=user.id,
                           ip_address=request.remote_addr, success=False)
            db.session.add(log)
            db.session.commit()
        else:
            flash('Invalid username or password.', 'danger')

    return render_template('login.html', orgs=orgs)


# ---------------------------------------------------------------------------
# LOGOUT
# ---------------------------------------------------------------------------

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ---------------------------------------------------------------------------
# DASHBOARD
# ---------------------------------------------------------------------------

@app.route('/dashboard')
def dashboard():
    user = _require_login()
    if not user:
        return redirect(url_for('login'))

    # Files shared with this user  â€” files_db only (no cross-db join)
    raw_files = (
        db.session.query(File, FileShare)
        .join(FileShare, File.id == FileShare.file_id)
        .filter(FileShare.user_id == user.id)
        .order_by(File.upload_date.desc())
        .all()
    )

    # Hydrate sender names from auth_db separately
    sender_ids = {f.sender_id for f, _ in raw_files if f.sender_id}
    sender_map: dict[int, User] = {}
    if sender_ids:
        senders = User.query.filter(User.id.in_(sender_ids)).all()
        sender_map = {u.id: u for u in senders}

    # Build a list of (File, FileShare, User|None) for the template
    shared_files = [
        (f, fs, sender_map.get(f.sender_id))
        for f, fs in raw_files
    ]

    # Org-scoped approved members for the recipient picker
    org_members = _org_members(user)

    org = (db.session.get(Organization, user.organization_id)
           if user.organization_id else None)

    pending_request = OrgRequest.query.filter_by(
        user_id=user.id, status='pending'
    ).first()

    all_orgs = Organization.query.order_by(Organization.org_name).all()

    return render_template(
        'dashboard.html',
        files=shared_files,
        org_members=org_members,
        current_user=user,
        org=org,
        pending_request=pending_request,
        all_orgs=all_orgs,
    )


# ---------------------------------------------------------------------------
# PRIVATE KEY â€” re-auth (AJAX, JSON)
# ---------------------------------------------------------------------------

@app.route('/get-private-key', methods=['POST'])
@limiter.limit("5 per minute")
def get_private_key():
    user = _require_login()
    if not user:
        return jsonify({'error': 'Not authenticated'}), 401
    password = request.form.get('password', '')
    if not password:
        return jsonify({'error': 'Password required'}), 400
    try:
        private_pem = CryptoUtils.decrypt_private_key(user.private_key, password)
        _audit(user.id, 'PRIVATE_KEY_VIEWED', details=f'IP={request.remote_addr}')
        return jsonify({'private_key': private_pem.decode('utf-8')})
    except ValueError:
        _audit(user.id, 'PRIVATE_KEY_FAILED', details='Wrong password')
        return jsonify({'error': 'Incorrect password.'}), 403


# ---------------------------------------------------------------------------
# DOWNLOAD PRIVATE KEY
# ---------------------------------------------------------------------------

@app.route('/download-private-key', methods=['POST'])
@limiter.limit("3 per hour")
def download_private_key():
    user = _require_login()
    if not user:
        return redirect(url_for('login'))
    password = request.form.get('password', '')
    try:
        private_pem = CryptoUtils.decrypt_private_key(user.private_key, password)
        _audit(user.id, 'PRIVATE_KEY_DOWNLOADED',
               details=f'IP={request.remote_addr}')
        return send_file(
            io.BytesIO(private_pem),
            as_attachment=True,
            download_name=f"{user.username}_private_key.pem",
            mimetype='application/x-pem-file'
        )
    except ValueError:
        flash('Incorrect password.', 'danger')
        return redirect(url_for('dashboard'))


# ---------------------------------------------------------------------------
# DOWNLOAD PUBLIC KEY
# ---------------------------------------------------------------------------

@app.route('/download-public-key/<int:user_id>')
def download_public_key(user_id):
    user = db.session.get(User, user_id)
    if not user or not user.public_key:
        abort(404)
    return send_file(
        io.BytesIO(user.public_key.encode()),
        as_attachment=True,
        download_name=f"{user.username}_public_key.pem",
        mimetype='application/x-pem-file'
    )


# ---------------------------------------------------------------------------
# ORGANIZATION â€” Create
# ---------------------------------------------------------------------------

@app.route('/create-organization', methods=['GET', 'POST'])
def create_organization():
    user = _require_login()
    if not user or not user.is_admin:
        flash('Admins only.', 'danger')
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        org_name = request.form.get('org_name', '').strip()
        if not org_name:
            flash('Organization name required.', 'warning')
            return redirect(url_for('create_organization'))
        if Organization.query.filter_by(org_name=org_name).first():
            flash('Organization name already taken.', 'warning')
            return redirect(url_for('create_organization'))

        org = Organization(org_name=org_name, created_by=user.id)
        db.session.add(org)
        db.session.flush()
        user.organization_id = org.id
        user.is_approved = True
        db.session.commit()
        _audit(user.id, 'ORG_CREATED', target_id=org.id,
               details=f'org={org_name}')
        flash(f'Organization "{org_name}" created!', 'success')
        return redirect(url_for('admin_dashboard'))

    return render_template('create_org.html')


# ---------------------------------------------------------------------------
# ORGANIZATION â€” List & Request Join
# ---------------------------------------------------------------------------

@app.route('/organizations')
def list_organizations():
    user = _require_login()
    if not user:
        return redirect(url_for('login'))

    orgs = Organization.query.order_by(Organization.org_name).all()
    pending_org_ids = {
        r.organization_id for r in
        OrgRequest.query.filter_by(user_id=user.id, status='pending').all()
    }
    return render_template('organizations.html', orgs=orgs,
                           pending_org_ids=pending_org_ids, current_user=user)


@app.route('/request-join/<int:org_id>', methods=['POST'])
def request_join(org_id):
    user = _require_login()
    if not user:
        return redirect(url_for('login'))

    org = db.session.get(Organization, org_id)
    if not org:
        abort(404)

    existing = OrgRequest.query.filter_by(
        user_id=user.id, organization_id=org_id
    ).filter(OrgRequest.status.in_(['pending', 'approved'])).first()
    if existing:
        flash('You already have an active request or membership.', 'info')
        return redirect(url_for('list_organizations'))

    req = OrgRequest(user_id=user.id, organization_id=org_id, status='pending')
    db.session.add(req)
    db.session.commit()
    _audit(user.id, 'JOIN_REQUEST', target_id=org_id,
           details=f'org={org.org_name}')
    flash(f'Join request sent to "{org.org_name}". Awaiting approval.', 'info')
    return redirect(url_for('list_organizations'))


# ---------------------------------------------------------------------------
# ADMIN â€” Approve / Reject / Remove user
# ---------------------------------------------------------------------------

@app.route('/approve-user/<int:request_id>', methods=['POST'])
def approve_user(request_id):
    admin = _require_login()
    if not admin or not admin.is_admin:
        abort(403)

    req = db.session.get(OrgRequest, request_id)
    if not req or req.status != 'pending':
        flash('Request not found or already resolved.', 'warning')
        return redirect(url_for('admin_dashboard'))

    # Org-scope guard: admin can only approve requests for their own org
    if req.organization_id != admin.organization_id:
        _audit(admin.id, 'APPROVE_DENIED', target_id=req.id,
               details='Cross-org approval attempt blocked')
        abort(403)

    target_user = db.session.get(User, req.user_id)
    if not target_user:
        flash('User not found.', 'danger')
        return redirect(url_for('admin_dashboard'))

    req.status = 'approved'
    req.resolved_at = datetime.now()
    target_user.organization_id = req.organization_id
    target_user.is_approved = True
    db.session.commit()

    org = db.session.get(Organization, req.organization_id)
    _audit(admin.id, 'USER_APPROVED', target_id=target_user.id,
           org_id=admin.organization_id,
           details=f'org={org.org_name if org else req.organization_id}')
    flash(f'User "{target_user.username}" approved.', 'success')
    return redirect(url_for('admin_dashboard'))


@app.route('/reject-user/<int:request_id>', methods=['POST'])
def reject_user(request_id):
    admin = _require_login()
    if not admin or not admin.is_admin:
        abort(403)

    req = db.session.get(OrgRequest, request_id)
    if not req or req.status != 'pending':
        flash('Request not found or already resolved.', 'warning')
        return redirect(url_for('admin_dashboard'))

    # Org-scope guard: admin can only reject requests for their own org
    if req.organization_id != admin.organization_id:
        _audit(admin.id, 'REJECT_DENIED', target_id=req.id,
               details='Cross-org rejection attempt blocked')
        abort(403)

    target_user = db.session.get(User, req.user_id)
    req.status = 'rejected'
    req.resolved_at = datetime.now()
    db.session.commit()

    _audit(admin.id, 'USER_REJECTED',
           target_id=(target_user.id if target_user else None),
           org_id=admin.organization_id,
           details=f'request_id={request_id}')
    flash('Join request rejected.', 'info')
    return redirect(url_for('admin_dashboard'))


@app.route('/remove-user/<int:user_id>', methods=['POST'])
def remove_user(user_id):
    admin = _require_login()
    if not admin or not admin.is_admin:
        abort(403)

    target = db.session.get(User, user_id)
    if not target:
        abort(404)

    # Org-scope guard: admin can only remove members of their own org
    if target.organization_id != admin.organization_id:
        _audit(admin.id, 'REMOVE_DENIED', target_id=user_id,
               details='Cross-org removal attempt blocked')
        abort(403)

    target.is_approved = False
    target.organization_id = None
    db.session.commit()
    _audit(admin.id, 'USER_REMOVED', target_id=user_id,
           org_id=admin.organization_id,
           details='Removed from org')
    flash(f'User "{target.username}" removed from organization.', 'info')
    return redirect(url_for('admin_dashboard'))


# ---------------------------------------------------------------------------
# UPLOAD â€” sign, encrypt, store  [REQUIRES org approval]
# ---------------------------------------------------------------------------

@app.route('/upload', methods=['POST'])
def upload_file():
    user = _require_login()
    if not user:
        return redirect(url_for('login'))

    # â”€â”€ Email verification gate (backend enforced) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if not user.email_verified:
        flash('â›” You must verify your email before uploading files.', 'warning')
        _audit(user.id, 'UPLOAD_BLOCKED', details='Email not verified')
        return redirect(url_for('dashboard'))

    if not _require_approved(user):
        flash('â›” You must be approved to upload files.', 'warning')
        _audit(user.id, 'UPLOAD_BLOCKED', details='Not approved')
        return redirect(url_for('dashboard'))

    if 'file' not in request.files or not request.files['file'].filename:
        flash('No file selected.', 'warning')
        return redirect(url_for('dashboard'))

    uploaded_file = request.files['file']

    # Decrypt sender's private key for signing
    try:
        sender_private_pem = CryptoUtils.decrypt_private_key(
            user.private_key, session['p_key'])
    except Exception:
        flash('Session key error. Please log in again.', 'danger')
        return redirect(url_for('logout'))

    # â”€â”€ Build recipient list (org-scoped + self) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    raw_ids = request.form.getlist('recipients')
    recipient_ids_set = {user.id}  # always include self

    for rid_str in raw_ids:
        try:
            rid = int(rid_str)
        except ValueError:
            continue
        candidate = db.session.get(User, rid)
        # BACKEND ENFORCEMENT: must be same org and approved
        if (candidate
                and candidate.is_approved
                and candidate.organization_id == user.organization_id):
            recipient_ids_set.add(rid)

    stored_name   = str(uuid.uuid4())
    enc_path      = os.path.join(Config.FILES_DIR, stored_name)
    tmp_plain_path = os.path.join(Config.FILES_DIR, f"{stored_name}.plain")

    try:
        uploaded_file.save(tmp_plain_path)

        aes_key, iv, file_hash = CryptoUtils.encrypt_file_chunked(
            tmp_plain_path, enc_path)
        file_size = os.path.getsize(tmp_plain_path)
        signature_b64 = CryptoUtils.sign_hash(file_hash, sender_private_pem)

        new_file = File(
            filename=secure_filename(uploaded_file.filename),
            stored_filename=stored_name,
            owner_id=user.id,
            sender_id=user.id,
            file_size=file_size,
            iv=iv,
            digital_signature=signature_b64,
        )
        db.session.add(new_file)
        db.session.flush()

        for rid in recipient_ids_set:
            recipient = db.session.get(User, rid)
            if not recipient or not recipient.public_key:
                continue
            enc_aes_key = CryptoUtils.encrypt_aes_key(aes_key,
                                                       recipient.public_key)
            db.session.add(FileShare(
                file_id=new_file.id,
                user_id=recipient.id,
                encrypted_aes_key=enc_aes_key,
            ))

        db.session.commit()
        _audit(user.id, 'FILE_UPLOADED', target_id=new_file.id,
               details=f'size={file_size}, recipients={len(recipient_ids_set)}')
        flash(
            f'âœ… "{new_file.filename}" encrypted, signed & shared with '
            f'{len(recipient_ids_set)} recipient(s).',
            'success'
        )

    except Exception as exc:
        db.session.rollback()
        logger.error("Upload failed: %s", exc)
        flash(f'Upload failed: {exc}', 'danger')
    finally:
        _safe_remove(tmp_plain_path)

    return redirect(url_for('dashboard'))


# ---------------------------------------------------------------------------
# DOWNLOAD â€” decrypt, verify signature, deliver  [REQUIRES org approval]
# ---------------------------------------------------------------------------

@app.route('/download/<int:file_id>')
def download_file(file_id):
    user = _require_login()
    if not user:
        return redirect(url_for('login'))

    # â”€â”€ Email verification gate (backend enforced) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if not user.email_verified:
        flash('â›” You must verify your email before downloading files.', 'warning')
        _audit(user.id, 'DOWNLOAD_BLOCKED', details=f'Email not verified. file_id={file_id}')
        return redirect(url_for('dashboard'))

    if not _require_approved(user):
        flash('â›” Organization approval required to download.', 'warning')
        _audit(user.id, 'DOWNLOAD_BLOCKED',
               details=f'Not approved. file_id={file_id}')
        return redirect(url_for('dashboard'))

    share = FileShare.query.filter_by(
        file_id=file_id, user_id=user.id).first()
    if not share:
        flash('â›” Access denied â€” you are not a recipient of this file.', 'danger')
        _audit(user.id, 'DOWNLOAD_DENIED',
               details=f'Not a recipient. file_id={file_id}')
        return redirect(url_for('dashboard'))

    file_record = db.session.get(File, file_id)
    if not file_record:
        abort(404)

    # Org-scope check â€” only applies when BOTH sides have an org
    sender = db.session.get(User, file_record.sender_id)
    if (sender and sender.organization_id
            and user.organization_id
            and sender.organization_id != user.organization_id):
        flash('â›” Cross-organization access denied.', 'danger')
        _audit(user.id, 'DOWNLOAD_DENIED',
               details=f'Cross-org. file_id={file_id}')
        return redirect(url_for('dashboard'))

    enc_path = os.path.join(Config.FILES_DIR, file_record.stored_filename)
    tmp_dec  = os.path.join(Config.FILES_DIR,
                            f"{file_record.stored_filename}.dec")

    try:
        private_key_pem = CryptoUtils.decrypt_private_key(
            user.private_key, session['p_key'])
        aes_key = CryptoUtils.decrypt_aes_key(
            share.encrypted_aes_key, private_key_pem)

        recomputed_hash = CryptoUtils.decrypt_file_chunked(
            enc_path, tmp_dec, aes_key, file_record.iv)

        # â”€â”€ MANDATORY SIGNATURE VERIFICATION â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        if not sender or not sender.public_key:
            raise ValueError("Sender public key unavailable â€” cannot verify.")

        is_valid = CryptoUtils.verify_hash_signature(
            recomputed_hash, file_record.digital_signature, sender.public_key)

        v_log = VerificationLog(
            file_id=file_id,
            verified_by=user.id,
            verification_status="VALID" if is_valid else "INVALID",
            ip_address=request.remote_addr,
        )
        db.session.add(v_log)
        db.session.commit()

        if not is_valid:
            _audit(user.id, 'SIGNATURE_INVALID', target_id=file_id,
                   details='Tamper detected on download')
            raise ValueError("âŒ Signature Invalid â€” File Integrity Compromised")

        _audit(user.id, 'FILE_DOWNLOADED', target_id=file_id)

        @after_this_request
        def _cleanup(response):
            _safe_remove(tmp_dec)
            return response

        return send_file(tmp_dec, as_attachment=True,
                         download_name=file_record.filename)

    except Exception as exc:
        _safe_remove(tmp_dec)
        logger.error("Download error for file %d: %s", file_id, exc)
        flash(f'âŒ {exc}', 'danger')
        return redirect(url_for('dashboard'))


# ---------------------------------------------------------------------------
# VERIFY SIGNATURE â€” standalone (shows result on a page)
# ---------------------------------------------------------------------------

@app.route('/verify/<int:file_id>')
@app.route('/verify-signature/<int:file_id>')
def verify_signature_standalone(file_id):
    user = _require_login()
    if not user:
        return redirect(url_for('login'))

    share = FileShare.query.filter_by(
        file_id=file_id, user_id=user.id).first()
    if not share:
        flash('â›” Access denied.', 'danger')
        return redirect(url_for('dashboard'))

    file_record = db.session.get(File, file_id)
    if not file_record:
        abort(404)

    sender = db.session.get(User, file_record.sender_id)

    result = {
        'file_id':         file_id,
        'filename':        file_record.filename,
        'sender':          sender.username if sender else 'Unknown',
        'sender_public_key': sender.public_key if sender else None,
        'timestamp':       (file_record.upload_date.isoformat()
                            if file_record.upload_date else None),
        'verified':        False,
        'integrity_flag':  False,
        'message':         '',
        'recomputed_hash': 'N/A',
    }

    enc_path = os.path.join(Config.FILES_DIR, file_record.stored_filename)
    tmp_dec  = os.path.join(Config.FILES_DIR,
                            f"{file_record.stored_filename}.ver.dec")

    try:
        private_key_pem = CryptoUtils.decrypt_private_key(
            user.private_key, session['p_key'])
        aes_key = CryptoUtils.decrypt_aes_key(
            share.encrypted_aes_key, private_key_pem)
        recomputed_hash = CryptoUtils.decrypt_file_chunked(
            enc_path, tmp_dec, aes_key, file_record.iv)

        result['recomputed_hash'] = recomputed_hash.hex()

        if not sender or not sender.public_key:
            raise ValueError("Sender public key unavailable.")

        is_valid = CryptoUtils.verify_hash_signature(
            recomputed_hash, file_record.digital_signature, sender.public_key)

        result['verified']      = is_valid
        result['integrity_flag'] = is_valid
        result['message'] = (
            'âœ… Digital Signature Verified â€” File is Authentic'
            if is_valid else
            'âŒ Signature INVALID â€” File Has Been Tampered'
        )

        v_log = VerificationLog(
            file_id=file_id,
            verified_by=user.id,
            verification_status='VALID' if is_valid else 'INVALID',
            ip_address=request.remote_addr,
        )
        db.session.add(v_log)
        db.session.commit()

        if not is_valid:
            _audit(user.id, 'SIGNATURE_INVALID', target_id=file_id,
                   details='Standalone verify â€” tamper detected')

    except Exception as exc:
        result['message'] = f'Error during verification: {exc}'
    finally:
        _safe_remove(tmp_dec)

    if _wants_json():
        return jsonify(result)
    return render_template('verify.html', result=result)


# ---------------------------------------------------------------------------
# PASSWORD CHANGE (username + current password)
# ---------------------------------------------------------------------------

@app.route('/change-password', methods=['GET', 'POST'])
def change_password():
    user = _require_login()
    if not user:
        return redirect(url_for('login'))

    if request.method == 'POST':
        old_pw  = request.form.get('old_password', '')
        new_pw  = request.form.get('new_password', '')

        if not bcrypt.checkpw(old_pw.encode(), user.password_hash.encode()):
            flash('Current password is incorrect.', 'danger')
            return render_template('change_password.html')

        if len(new_pw) < 8:
            flash('New password must be at least 8 characters.', 'danger')
            return render_template('change_password.html')

        # Re-encrypt the private key with the new password
        try:
            old_priv_pem = CryptoUtils.decrypt_private_key(
                user.private_key, old_pw)
            user.private_key   = CryptoUtils.encrypt_private_key(
                old_priv_pem, new_pw)
            user.password_hash = bcrypt.hashpw(
                new_pw.encode(), bcrypt.gensalt()).decode()
            db.session.commit()
            _audit(user.id, 'PASSWORD_CHANGED')
            session.clear()
            flash('Password changed. Please log in with your new password.',
                  'success')
            return redirect(url_for('login'))
        except Exception as exc:
            flash(f'Failed to change password: {exc}', 'danger')

    return render_template('change_password.html')


# ---------------------------------------------------------------------------
# ADMIN DASHBOARD
# ---------------------------------------------------------------------------

@app.route('/admin')
def admin_dashboard():
    user = _require_login()
    if not user or not user.is_admin:
        flash('Admins only.', 'danger')
        return redirect(url_for('login'))

    admin_org_id = user.organization_id

    # â”€â”€ Only show members of THIS admin's organization â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if admin_org_id:
        users = (User.query
                 .filter(User.organization_id == admin_org_id)
                 .order_by(User.username).all())
    else:
        # Admin with no org yet â€” show only themselves
        users = [user]

    org_member_ids = {u.id for u in users}

    # â”€â”€ Only show files uploaded by org members â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if org_member_ids:
        files = (File.query
                 .filter(File.sender_id.in_(org_member_ids))
                 .order_by(File.upload_date.desc()).all())
    else:
        files = []

    # â”€â”€ Only show join requests for this org â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if admin_org_id:
        pending_reqs = OrgRequest.query.filter_by(
            organization_id=admin_org_id, status='pending').all()
    else:
        pending_reqs = []

    req_data = []
    for r in pending_reqs:
        req_user = db.session.get(User, r.user_id)
        req_org  = db.session.get(Organization, r.organization_id)
        req_data.append({'req': r, 'user': req_user, 'org': req_org})

    # â”€â”€ Only show audit logs for this org â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    if admin_org_id:
        audit_logs = (AuditLog.query
                      .filter(AuditLog.org_id == admin_org_id)
                      .order_by(AuditLog.timestamp.desc()).limit(100).all())
    else:
        audit_logs = []

    # â”€â”€ Build lookup maps â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
    all_orgs = Organization.query.all()
    org_map  = {o.id: o.org_name for o in all_orgs}
    user_map = {u.id: u.username for u in users}

    # Own org object
    org = db.session.get(Organization, admin_org_id) if admin_org_id else None

    return render_template('admin.html',
                           users=users, files=files,
                           orgs=[org] if org else [],
                           req_data=req_data,
                           audit_logs=audit_logs,
                           user_map=user_map,
                           org_map=org_map,
                           admin_org=org)


@app.route('/admin/open-storage')
def open_storage():
    user = _require_login()
    if not user or not user.is_admin:
        abort(403)
    try:
        os.startfile(Config.STORAGE_DIR)
        flash('Opened storage folder.', 'info')
    except Exception as exc:
        flash(f'Could not open folder: {exc}', 'warning')
    return redirect(url_for('admin_dashboard'))


@app.route('/admin/download-raw/<int:file_id>')
def download_raw(file_id):
    user = _require_login()
    if not user or not user.is_admin:
        abort(403)

    file_record = db.session.get(File, file_id)
    if not file_record:
        abort(404)

    file_path = os.path.join(Config.FILES_DIR, file_record.stored_filename)
    if not os.path.exists(file_path):
        flash('Encrypted file not found on disk.', 'danger')
        return redirect(url_for('admin_dashboard'))

    return send_file(
        file_path,
        as_attachment=True,
        download_name=f"{file_record.stored_filename}.enc"
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)

