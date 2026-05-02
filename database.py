from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase

class Base(DeclarativeBase):
    pass

db = SQLAlchemy(model_class=Base)

def init_db(app):
    app.config['SQLALCHEMY_BINDS'] = {
        'auth_db': f"sqlite:///{app.config['AUTH_DATABASE_URI']}",
        'files_db': f"sqlite:///{app.config['FILES_DATABASE_URI']}"
    }
    # Default engine is required by SQLAlchemy but we use binds explicitly
    app.config['SQLALCHEMY_DATABASE_URI'] = f"sqlite:///{app.config['AUTH_DATABASE_URI']}"
    
    db.init_app(app)
    with app.app_context():
        db.create_all()
