import uuid
from datetime import timedelta
from decimal import Decimal

from django.contrib.auth.hashers import check_password, make_password
from django.db import models
from django.db.models import Q, Sum
from django.utils import timezone


class TransactionType(models.TextChoices):
    INCOME = "income", "Income"
    EXPENSE = "expense", "Expense"


class RecurringFrequency(models.TextChoices):
    DAILY = "daily", "Daily"
    WEEKLY = "weekly", "Weekly"
    MONTHLY = "monthly", "Monthly"
    YEARLY = "yearly", "Yearly"


class BudgetPeriod(models.TextChoices):
    WEEKLY = "weekly", "Weekly"
    MONTHLY = "monthly", "Monthly"


class User(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255)
    email = models.EmailField(unique=True)
    password_hash = models.CharField(max_length=255)
    currency = models.CharField(max_length=10, default="USD")
    created_at = models.DateTimeField(auto_now_add=True)

    @classmethod
    def register(cls, name, email, password, currency="USD"):
        return cls.objects.create(
            name=name,
            email=email,
            password_hash=make_password(password),
            currency=currency,
        )

    def login(self, password):
        return check_password(password, self.password_hash)

    @property
    def is_authenticated(self):
        return True

    @property
    def is_anonymous(self):
        return False

    @property
    def is_active(self):
        return True

    def __str__(self):
        return self.name


class Category(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        User, null=True, blank=True, on_delete=models.CASCADE, related_name="categories"
    )
    name = models.CharField(max_length=255)
    type = models.CharField(max_length=10, choices=TransactionType.choices)
    icon = models.CharField(max_length=100, blank=True, default="")
    color = models.CharField(max_length=20, blank=True, default="")
    is_default = models.BooleanField(default=False)

    @classmethod
    def getByUser(cls, user_id):
        return cls.objects.filter(Q(user_id=user_id) | Q(is_default=True))

    @classmethod
    def getDefaults(cls):
        return cls.objects.filter(is_default=True)

    def __str__(self):
        return self.name


class Transaction(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="transactions")
    category = models.ForeignKey(
        Category, on_delete=models.SET_NULL, null=True, related_name="transactions"
    )
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    type = models.CharField(max_length=10, choices=TransactionType.choices)
    description = models.CharField(max_length=255, blank=True, default="")
    date = models.DateField(default=timezone.localdate)
    created_at = models.DateTimeField(auto_now_add=True)

    @classmethod
    def getByUser(cls, user_id):
        return cls.objects.filter(user_id=user_id).order_by("-date", "-created_at")

    @classmethod
    def getSummary(cls, period, user_id=None):
        qs = cls.objects.all()
        if user_id:
            qs = qs.filter(user_id=user_id)

        today = timezone.localdate()
        if period == "monthly":
            qs = qs.filter(date__year=today.year, date__month=today.month)
        elif period == "weekly":
            start_of_week = today - timedelta(days=today.weekday())
            qs = qs.filter(date__gte=start_of_week, date__lte=today)

        return qs.values("type").annotate(total=Sum("amount"))

    @classmethod
    def getBalance(cls, user_id):
        totals = cls.objects.filter(user_id=user_id).values("type").annotate(total=Sum("amount"))
        income = Decimal("0.00")
        expense = Decimal("0.00")
        for item in totals:
            if item["type"] == TransactionType.INCOME:
                income = item["total"] or Decimal("0.00")
            elif item["type"] == TransactionType.EXPENSE:
                expense = item["total"] or Decimal("0.00")
        return income - expense

    def __str__(self):
        return f"{self.user.name} - {self.amount} ({self.type})"


class RecurringTransaction(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="recurring_transactions"
    )
    category = models.ForeignKey(
        Category,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="recurring_transactions",
    )
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    type = models.CharField(max_length=10, choices=TransactionType.choices)
    frequency = models.CharField(max_length=20, choices=RecurringFrequency.choices)
    next_execution = models.DateField()
    is_active = models.BooleanField(default=True)

    def execute(self):
        if not self.is_active or self.next_execution > timezone.localdate():
            return None

        transaction = Transaction.objects.create(
            user=self.user,
            category=self.category,
            amount=self.amount,
            type=self.type,
            description=f"Auto-generated ({self.frequency})",
            date=self.next_execution,
        )
        self.next_execution = self._compute_next_execution()
        self.save(update_fields=["next_execution"])
        return transaction

    def pause(self):
        self.is_active = False
        self.save(update_fields=["is_active"])

    def resume(self):
        self.is_active = True
        self.save(update_fields=["is_active"])

    def _compute_next_execution(self):
        if self.frequency == RecurringFrequency.DAILY:
            return self.next_execution + timedelta(days=1)
        if self.frequency == RecurringFrequency.WEEKLY:
            return self.next_execution + timedelta(days=7)
        if self.frequency == RecurringFrequency.MONTHLY:
            return self.next_execution + timedelta(days=30)
        if self.frequency == RecurringFrequency.YEARLY:
            return self.next_execution + timedelta(days=365)
        return self.next_execution

    def __str__(self):
        return f"{self.user.name} - {self.amount} ({self.frequency})"


class Budget(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="budgets")
    category = models.ForeignKey(
        Category, on_delete=models.CASCADE, related_name="budgets"
    )
    amount_limit = models.DecimalField(max_digits=12, decimal_places=2)
    period = models.CharField(max_length=10, choices=BudgetPeriod.choices)
    start_date = models.DateField()
    end_date = models.DateField()

    def getProgress(self):
        spent = (
            Transaction.objects.filter(
                user=self.user,
                category=self.category,
                type=TransactionType.EXPENSE,
                date__range=[self.start_date, self.end_date],
            ).aggregate(total=Sum("amount"))["total"]
            or Decimal("0.00")
        )
        if self.amount_limit == 0:
            return Decimal("0.00")
        return (spent / self.amount_limit) * Decimal("100")

    def isExceeded(self):
        return self.getProgress() > Decimal("100")

    def getRemainingAmount(self):
        spent = (
            Transaction.objects.filter(
                user=self.user,
                category=self.category,
                type=TransactionType.EXPENSE,
                date__range=[self.start_date, self.end_date],
            ).aggregate(total=Sum("amount"))["total"]
            or Decimal("0.00")
        )
        return self.amount_limit - spent

    def __str__(self):
        return f"{self.user.name} - {self.category.name} ({self.period})"


class BlacklistedToken(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="blacklisted_tokens")
    jti = models.CharField(max_length=64, unique=True)
    expires_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user.email} - {self.jti}"


class PasswordResetToken(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="password_reset_tokens"
    )
    token = models.CharField(max_length=64, unique=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    @property
    def is_valid(self):
        return self.used_at is None and self.expires_at > timezone.now()

    def __str__(self):
        return f"Password reset token for {self.user.email}"