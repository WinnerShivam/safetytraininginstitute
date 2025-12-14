from fastapi import FastAPI, APIRouter, HTTPException, Depends, status
from fastapi.responses import FileResponse
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional
import uuid
from datetime import datetime, timezone, timedelta
import json
import bcrypt
import jwt
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import razorpay
from reportlab.lib.pagesizes import letter, landscape
from reportlab.pdfgen import canvas
from reportlab.lib.utils import ImageReader
from io import BytesIO
from reportlab.lib import colors
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# JSON Database directory
JSON_DB_DIR = ROOT_DIR / 'json_db'
JSON_DB_DIR.mkdir(exist_ok=True)

# Certificates directory
CERTIFICATES_DIR = ROOT_DIR / 'certificates'
CERTIFICATES_DIR.mkdir(exist_ok=True)

# JWT Configuration
JWT_SECRET = os.environ.get('JWT_SECRET', '8f3c1a9e0c5b4d2a9f7e1c6b8a4d3e9f0a7c2b5e1d4f6a8b9c0e2d1')
JWT_ALGORITHM = 'HS256'
JWT_EXPIRATION_HOURS = 24

# Razorpay Configuration (placeholder keys)
RAZORPAY_KEY_ID = os.environ.get('RAZORPAY_KEY_ID', 'rzp_live_RqwmkFY0bmDTMI')
RAZORPAY_KEY_SECRET = os.environ.get('RAZORPAY_KEY_SECRET', 'HxiJ1ES4T3Mx4SnLKpOS3Kbx')

try:
    razorpay_client = razorpay.Client(auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET))
except:
    razorpay_client = None

# Create the main app without a prefix
app = FastAPI()

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")

security = HTTPBearer()

# ================= JSON HELPERS =================

def read_json(filename: str):
    path = JSON_DB_DIR / filename
    if path.exists():
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return []

def write_json(filename: str, data):
    path = JSON_DB_DIR / filename
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def initialize_json_db():
    files = [
        "users.json",
        "courses.json",
        "chapters.json",
        "purchases.json",
        "progress.json",
        "certificates.json",
    ]
    for file in files:
        path = JSON_DB_DIR / file
        if not path.exists():
            write_json(file, [])

initialize_json_db()
# ============= MODELS =============

class SignupRequest(BaseModel):
    email: EmailStr
    password: str
    name: str

class LoginRequest(BaseModel):
    email: EmailStr
    password: str

class AuthResponse(BaseModel):
    token: str
    user: dict

class Course(BaseModel):
    id: str
    title: str
    description: str
    price: int
    instructor: str
    banner: str
    created_at: str
    chapter_count: int

class Chapter(BaseModel):
    id: str
    course_id: str
    title: str
    video_url: str
    order: int
    duration: str

class CourseCreate(BaseModel):
    title: str
    description: str
    price: int
    instructor: str
    banner: str

class ChapterCreate(BaseModel):
    course_id: str
    title: str
    video_url: str
    order: int
    duration: str

class CreateOrderRequest(BaseModel):
    course_id: str
    amount: int

class VerifyPaymentRequest(BaseModel):
    razorpay_order_id: str
    razorpay_payment_id: str
    razorpay_signature: str
    course_id: str

class ProgressUpdate(BaseModel):
    course_id: str
    chapter_id: str
    completed: bool

# ============= AUTH HELPERS =============

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = payload.get('user_id')
        if not user_id:
            raise HTTPException(status_code=401, detail="Invalid token")
        
        users = read_json('users.json')
        user = next((u for u in users if u['id'] == user_id), None)
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        
        return user
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_admin_user(user: dict = Depends(get_current_user)):
    if user.get('role') != 'admin':
        raise HTTPException(status_code=403, detail="Admin access required")
    return user

# ============= AUTHENTICATION ROUTES =============

@api_router.get("/certificates/verify/{certificate_id}")
async def verify_certificate(certificate_id: str):
    certificates = read_json('certificates.json')

    cert = next((c for c in certificates if c['id'] == certificate_id), None)

    if not cert:
        return {
            "valid": False,
            "message": "Certificate not found"
        }

    return {
        "valid": True,
        "certificate_id": cert["id"],
        "student_name": cert["user_name"],
        "course_title": cert["course_title"],
        "issued_at": cert["issued_at"]
    }


@api_router.post("/auth/signup", response_model=AuthResponse)
async def signup(request: SignupRequest):
    users = read_json('users.json')
    
    # Check if email exists
    if any(u['email'] == request.email for u in users):
        raise HTTPException(status_code=400, detail="Email already registered")
    
    # Hash password
    hashed_password = bcrypt.hashpw(request.password.encode(), bcrypt.gensalt()).decode()
    
    # Create new user
    new_user = {
        "id": f"user-{uuid.uuid4().hex[:8]}",
        "email": request.email,
        "password": hashed_password,
        "name": request.name,
        "role": "user",
        "created_at": datetime.now(timezone.utc).isoformat()
    }
    
    users.append(new_user)
    write_json('users.json', users)
    
    # Generate JWT token
    token = jwt.encode(
        {
            "user_id": new_user['id'],
            "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS)
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )
    
    user_data = {k: v for k, v in new_user.items() if k != 'password'}
    return {"token": token, "user": user_data}

@api_router.post("/auth/login", response_model=AuthResponse)
async def login(request: LoginRequest):
    users = read_json('users.json')
    
    # Find user
    user = next((u for u in users if u['email'] == request.email), None)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    # Verify password
    if not bcrypt.checkpw(request.password.encode(), user['password'].encode()):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    # Generate JWT token
    token = jwt.encode(
        {
            "user_id": user['id'],
            "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS)
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )
    
    user_data = {k: v for k, v in user.items() if k != 'password'}
    return {"token": token, "user": user_data}

@api_router.get("/auth/me")
async def get_me(user: dict = Depends(get_current_user)):
    user_data = {k: v for k, v in user.items() if k != 'password'}
    return user_data

# ============= PUBLIC COURSE ROUTES =============

@api_router.get("/courses", response_model=List[Course])
async def get_courses():
    courses = read_json('courses.json')
    return courses

@api_router.get("/courses/{course_id}")
async def get_course(course_id: str):
    courses = read_json('courses.json')
    course = next((c for c in courses if c['id'] == course_id), None)
    if not course:
        raise HTTPException(status_code=404, detail="Course not found")
    
    chapters = read_json('chapters.json')
    course_chapters = [ch for ch in chapters if ch['course_id'] == course_id]
    course_chapters.sort(key=lambda x: x['order'])
    
    return {**course, "chapters": course_chapters}

# ============= USER DASHBOARD ROUTES =============

@api_router.get("/user/purchased-courses")
async def get_purchased_courses(user: dict = Depends(get_current_user)):
    purchases = read_json('purchases.json')
    user_purchases = [p for p in purchases if p['user_id'] == user['id'] and p['status'] == 'completed']
    
    courses = read_json('courses.json')
    purchased_course_ids = [p['course_id'] for p in user_purchases]
    purchased_courses = [c for c in courses if c['id'] in purchased_course_ids]
    
    # Add progress info
    progress_data = read_json('progress.json')
    for course in purchased_courses:
        chapters = read_json('chapters.json')
        course_chapters = [ch for ch in chapters if ch['course_id'] == course['id']]
        total_chapters = len(course_chapters)
        
        user_progress = [p for p in progress_data if p['user_id'] == user['id'] and p['course_id'] == course['id'] and p['completed']]
        completed_chapters = len(user_progress)
        
        course['progress'] = {
            "total_chapters": total_chapters,
            "completed_chapters": completed_chapters,
            "percentage": int((completed_chapters / total_chapters * 100) if total_chapters > 0 else 0)
        }
    
    return purchased_courses

@api_router.get("/user/course/{course_id}/player")
async def get_course_player(course_id: str, user: dict = Depends(get_current_user)):
    # Check if user purchased the course
    purchases = read_json('purchases.json')
    has_purchased = any(p['user_id'] == user['id'] and p['course_id'] == course_id and p['status'] == 'completed' for p in purchases)
    
    if not has_purchased:
        raise HTTPException(status_code=403, detail="You haven't purchased this course")
    
    courses = read_json('courses.json')
    course = next((c for c in courses if c['id'] == course_id), None)
    if not course:
        raise HTTPException(status_code=404, detail="Course not found")
    
    chapters = read_json('chapters.json')
    course_chapters = [ch for ch in chapters if ch['course_id'] == course_id]
    course_chapters.sort(key=lambda x: x['order'])
    
    # Get progress
    progress_data = read_json('progress.json')
    user_progress = [p for p in progress_data if p['user_id'] == user['id'] and p['course_id'] == course_id]
    
    # Mark completed chapters
    completed_chapter_ids = [p['chapter_id'] for p in user_progress if p['completed']]
    for chapter in course_chapters:
        chapter['completed'] = chapter['id'] in completed_chapter_ids
    
    return {**course, "chapters": course_chapters}

@api_router.post("/user/progress")
async def update_progress(progress: ProgressUpdate, user: dict = Depends(get_current_user)):
    progress_data = read_json('progress.json')
    
    # Find existing progress
    existing = next((p for p in progress_data if 
                     p['user_id'] == user['id'] and 
                     p['course_id'] == progress.course_id and 
                     p['chapter_id'] == progress.chapter_id), None)
    
    if existing:
        existing['completed'] = progress.completed
        existing['updated_at'] = datetime.now(timezone.utc).isoformat()
    else:
        progress_data.append({
            "id": f"progress-{uuid.uuid4().hex[:8]}",
            "user_id": user['id'],
            "course_id": progress.course_id,
            "chapter_id": progress.chapter_id,
            "completed": progress.completed,
            "updated_at": datetime.now(timezone.utc).isoformat()
        })
    
    write_json('progress.json', progress_data)
    
    # Check if all chapters completed
    chapters = read_json('chapters.json')
    course_chapters = [ch for ch in chapters if ch['course_id'] == progress.course_id]
    user_progress = [p for p in progress_data if p['user_id'] == user['id'] and p['course_id'] == progress.course_id and p['completed']]
    
    course_completed = len(user_progress) == len(course_chapters)
    
    return {"success": True, "course_completed": course_completed}

# ============= CERTIFICATE ROUTES =============

def generate_certificate(user_name: str, course_title: str, certificate_id: str):
    buffer = BytesIO()
    
    # Create PDF in landscape mode
    c = canvas.Canvas(buffer, pagesize=landscape(letter))
    width, height = landscape(letter)
    
    # Background - elegant border
    c.setStrokeColor(colors.HexColor('#0f3e3e'))
    c.setLineWidth(3)
    c.rect(30, 30, width-60, height-60, stroke=1, fill=0)
    
    c.setLineWidth(1)
    c.rect(40, 40, width-80, height-80, stroke=1, fill=0)
    
    # Title
    c.setFont("Helvetica-Bold", 40)
    c.setFillColor(colors.HexColor('#0f3e3e'))
    c.drawCentredString(width/2, height-100, "Certificate of Completion")
    
    # Body text
    c.setFont("Helvetica", 16)
    c.setFillColor(colors.black)
    c.drawCentredString(width/2, height-160, "This is to certify that")
    
    # Name
    c.setFont("Helvetica-Bold", 32)
    c.setFillColor(colors.HexColor('#0f3e3e'))
    c.drawCentredString(width/2, height-210, user_name)
    
    # Course details
    c.setFont("Helvetica", 16)
    c.setFillColor(colors.black)
    c.drawCentredString(width/2, height-260, "has successfully completed the course")
    
    c.setFont("Helvetica-Bold", 22)
    c.setFillColor(colors.HexColor('#0f3e3e'))
    c.drawCentredString(width/2, height-300, course_title)
    
    # Date
    c.setFont("Helvetica", 14)
    c.setFillColor(colors.black)
    completion_date = datetime.now(timezone.utc).strftime("%B %d, %Y")
    c.drawCentredString(width/2, height-360, f"Date of Completion: {completion_date}")
    
    # Certificate ID
    c.setFont("Helvetica", 10)
    c.setFillColor(colors.grey)
    c.drawCentredString(width/2, 60, f"Certificate ID: {certificate_id}")
    
    # -------- Signature Image --------
    signature_path = ROOT_DIR / "assets" / "signature.png"

    if signature_path.exists():
        signature = ImageReader(str(signature_path))
        c.drawImage(
        signature,
        width/2 - 60,     # X position (centered)
        height - 440,     # Y position (just above line)
        width=120,
        height=50,
        mask='auto'
    )
    c.setStrokeColor(colors.black)
    c.line(width/2 - 100, height-450, width/2 + 100, height-450)
    c.setFont("Helvetica", 12)
    c.drawCentredString(width/2, height-470, "Authorized Signature")
    logo_path = ROOT_DIR / "assets" / "logo.png"
    if logo_path.exists():
        logo = ImageReader(str(logo_path))
        c.drawImage(
        logo,
        width/2 - 35,     # center logo
        height - 540,     # 👈 line ke just baad
        width=50,
        height=50,
        mask='auto'
    )

    c.save()
    buffer.seek(0)
    return buffer

@api_router.post("/user/generate-certificate/{course_id}")
async def generate_course_certificate(course_id: str, user: dict = Depends(get_current_user)):
    # Check if user completed the course
    chapters = read_json('chapters.json')
    course_chapters = [ch for ch in chapters if ch['course_id'] == course_id]
    
    progress_data = read_json('progress.json')
    user_progress = [p for p in progress_data if p['user_id'] == user['id'] and p['course_id'] == course_id and p['completed']]
    
    if len(user_progress) < len(course_chapters):
        raise HTTPException(status_code=400, detail="Course not completed yet")
    
    # Check if certificate already exists
    certificates = read_json('certificates.json')
    existing_cert = next((c for c in certificates if c['user_id'] == user['id'] and c['course_id'] == course_id), None)
    
    if existing_cert:
        return existing_cert
    
    # Get course details
    courses = read_json('courses.json')
    course = next((c for c in courses if c['id'] == course_id), None)
    if not course:
        raise HTTPException(status_code=404, detail="Course not found")
    
    # Generate certificate
    certificate_id = f"CERT-{uuid.uuid4().hex[:12].upper()}"
    pdf_buffer = generate_certificate(
        user['name'],
        course['title'],
        certificate_id
    )

    certificate_record = {
        "id": certificate_id,
        "user_id": user['id'],
        "user_name": user['name'],
        "course_id": course_id,
        "course_title": course['title'],
        "issued_at": datetime.now(timezone.utc).isoformat()
    }

    
    certificates.append(certificate_record)
    write_json('certificates.json', certificates)
    
    return certificate_record

@api_router.get("/user/certificates")
async def get_user_certificates(user: dict = Depends(get_current_user)):
    certificates = read_json('certificates.json')
    user_certificates = [c for c in certificates if c['user_id'] == user['id']]
    return user_certificates

from fastapi.responses import StreamingResponse

@api_router.get("/user/certificate/download/{certificate_id}")
async def download_certificate_public(certificate_id: str):
    certificates = read_json("certificates.json")

    cert = next((c for c in certificates if c["id"] == certificate_id), None)
    if not cert:
        raise HTTPException(status_code=404, detail="Certificate not found")

    pdf_buffer = generate_certificate(
        cert["user_name"],
        cert["course_title"],
        cert["id"]
    )

    return StreamingResponse(
        pdf_buffer,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{certificate_id}.pdf"'
        }
    )


# ============= PAYMENT ROUTES =============

@api_router.post("/payment/create-order")
async def create_order(request: CreateOrderRequest, user: dict = Depends(get_current_user)):
    # Check if course exists
    courses = read_json('courses.json')
    course = next((c for c in courses if c['id'] == request.course_id), None)
    if not course:
        raise HTTPException(status_code=404, detail="Course not found")
    
    # Check if already purchased
    purchases = read_json('purchases.json')
    if any(p['user_id'] == user['id'] and p['course_id'] == request.course_id and p['status'] == 'completed' for p in purchases):
        raise HTTPException(status_code=400, detail="Course already purchased")
    
    if not razorpay_client:
        # For demo/testing when Razorpay keys not configured
        demo_order = {
            "id": f"order_{uuid.uuid4().hex[:16]}",
            "amount": request.amount,
            "currency": "INR",
            "status": "created"
        }
        return {**demo_order, "key_id": RAZORPAY_KEY_ID}
    
    try:
        # Create Razorpay order
        order = razorpay_client.order.create({
            "amount": request.amount * 100,  # Convert to paise
            "currency": "INR",
            "payment_capture": 1
        })
        
        return {**order, "key_id": RAZORPAY_KEY_ID}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Payment order creation failed: {str(e)}")

@api_router.post("/payment/verify")
async def verify_payment(request: VerifyPaymentRequest, user: dict = Depends(get_current_user)):
    if razorpay_client:
        try:
            # Verify signature
            razorpay_client.utility.verify_payment_signature({
                'razorpay_order_id': request.razorpay_order_id,
                'razorpay_payment_id': request.razorpay_payment_id,
                'razorpay_signature': request.razorpay_signature
            })
        except Exception as e:
            raise HTTPException(status_code=400, detail="Payment verification failed")
    
    # Get course details
    courses = read_json('courses.json')
    course = next((c for c in courses if c['id'] == request.course_id), None)
    if not course:
        raise HTTPException(status_code=404, detail="Course not found")
    
    # Record purchase
    purchases = read_json('purchases.json')
    purchase = {
        "id": f"purchase-{uuid.uuid4().hex[:8]}",
        "user_id": user['id'],
        "course_id": request.course_id,
        "amount": course['price'],
        "razorpay_order_id": request.razorpay_order_id,
        "razorpay_payment_id": request.razorpay_payment_id,
        "status": "completed",
        "purchased_at": datetime.now(timezone.utc).isoformat()
    }
    
    purchases.append(purchase)
    write_json('purchases.json', purchases)
    
    return {"success": True, "message": "Payment verified and course unlocked"}

@api_router.get("/payment/razorpay-key")
async def get_razorpay_key():
    return {"key_id": RAZORPAY_KEY_ID}

# ============= ADMIN ROUTES =============

@api_router.get("/admin/dashboard")
async def admin_dashboard(admin: dict = Depends(get_admin_user)):
    users = read_json('users.json')
    courses = read_json('courses.json')
    purchases = read_json('purchases.json')
    
    total_users = len([u for u in users if u['role'] == 'user'])
    total_courses = len(courses)
    total_purchases = len([p for p in purchases if p['status'] == 'completed'])
    total_revenue = sum(p['amount'] for p in purchases if p['status'] == 'completed')
    
    return {
        "total_users": total_users,
        "total_courses": total_courses,
        "total_purchases": total_purchases,
        "total_revenue": total_revenue
    }

@api_router.get("/admin/users")
async def get_all_users(admin: dict = Depends(get_admin_user)):
    users = read_json('users.json')
    return [{k: v for k, v in u.items() if k != 'password'} for u in users if u['role'] == 'user']

@api_router.get("/admin/purchases")
async def get_all_purchases(admin: dict = Depends(get_admin_user)):
    purchases = read_json('purchases.json')
    users = read_json('users.json')
    courses = read_json('courses.json')
    
    # Enrich purchase data
    for purchase in purchases:
        user = next((u for u in users if u['id'] == purchase['user_id']), None)
        course = next((c for c in courses if c['id'] == purchase['course_id']), None)
        purchase['user_name'] = user['name'] if user else 'Unknown'
        purchase['course_title'] = course['title'] if course else 'Unknown'
    
    return purchases

@api_router.post("/admin/courses", response_model=Course)
async def create_course(course: CourseCreate, admin: dict = Depends(get_admin_user)):
    courses = read_json('courses.json')
    
    new_course = {
        "id": f"course-{uuid.uuid4().hex[:8]}",
        "title": course.title,
        "description": course.description,
        "price": course.price,
        "instructor": course.instructor,
        "banner": course.banner,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "chapter_count": 0
    }
    
    courses.append(new_course)
    write_json('courses.json', courses)
    
    return new_course

@api_router.put("/admin/courses/{course_id}")
async def update_course(course_id: str, course: CourseCreate, admin: dict = Depends(get_admin_user)):
    courses = read_json('courses.json')
    
    existing = next((c for c in courses if c['id'] == course_id), None)
    if not existing:
        raise HTTPException(status_code=404, detail="Course not found")
    
    existing['title'] = course.title
    existing['description'] = course.description
    existing['price'] = course.price
    existing['instructor'] = course.instructor
    existing['banner'] = course.banner
    
    write_json('courses.json', courses)
    return existing

@api_router.delete("/admin/courses/{course_id}")
async def delete_course(course_id: str, admin: dict = Depends(get_admin_user)):
    courses = read_json('courses.json')
    chapters = read_json('chapters.json')
    
    courses = [c for c in courses if c['id'] != course_id]
    chapters = [ch for ch in chapters if ch['course_id'] != course_id]
    
    write_json('courses.json', courses)
    write_json('chapters.json', chapters)
    
    return {"success": True}

@api_router.get("/admin/courses/{course_id}/chapters")
async def get_course_chapters(course_id: str, admin: dict = Depends(get_admin_user)):
    chapters = read_json('chapters.json')
    course_chapters = [ch for ch in chapters if ch['course_id'] == course_id]
    course_chapters.sort(key=lambda x: x['order'])
    return course_chapters

@api_router.post("/admin/chapters", response_model=Chapter)
async def create_chapter(chapter: ChapterCreate, admin: dict = Depends(get_admin_user)):
    chapters = read_json('chapters.json')
    
    new_chapter = {
        "id": f"ch-{uuid.uuid4().hex[:8]}",
        "course_id": chapter.course_id,
        "title": chapter.title,
        "video_url": chapter.video_url,
        "order": chapter.order,
        "duration": chapter.duration
    }
    
    chapters.append(new_chapter)
    write_json('chapters.json', chapters)
    
    # Update course chapter count
    courses = read_json('courses.json')
    course = next((c for c in courses if c['id'] == chapter.course_id), None)
    if course:
        course['chapter_count'] = len([ch for ch in chapters if ch['course_id'] == chapter.course_id])
        write_json('courses.json', courses)
    
    return new_chapter

@api_router.put("/admin/chapters/{chapter_id}")
async def update_chapter(chapter_id: str, chapter: ChapterCreate, admin: dict = Depends(get_admin_user)):
    chapters = read_json('chapters.json')
    
    existing = next((ch for ch in chapters if ch['id'] == chapter_id), None)
    if not existing:
        raise HTTPException(status_code=404, detail="Chapter not found")
    
    existing['title'] = chapter.title
    existing['video_url'] = chapter.video_url
    existing['order'] = chapter.order
    existing['duration'] = chapter.duration
    
    write_json('chapters.json', chapters)
    return existing

@api_router.delete("/admin/chapters/{chapter_id}")
async def delete_chapter(chapter_id: str, admin: dict = Depends(get_admin_user)):
    chapters = read_json('chapters.json')
    chapter = next((ch for ch in chapters if ch['id'] == chapter_id), None)
    
    if not chapter:
        raise HTTPException(status_code=404, detail="Chapter not found")
    
    course_id = chapter['course_id']
    chapters = [ch for ch in chapters if ch['id'] != chapter_id]
    write_json('chapters.json', chapters)
    
    # Update course chapter count
    courses = read_json('courses.json')
    course = next((c for c in courses if c['id'] == course_id), None)
    if course:
        course['chapter_count'] = len([ch for ch in chapters if ch['course_id'] == course_id])
        write_json('courses.json', courses)
    
    return {"success": True}

@api_router.get("/admin/certificates")
async def get_all_certificates(admin: dict = Depends(get_admin_user)):
    certificates = read_json('certificates.json')
    return certificates

# ============= INCLUDE ROUTER =============

app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)