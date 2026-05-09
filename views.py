import csv
import secrets
from datetime import timedelta
from decimal import Decimal

from django.contrib.auth.hashers import make_password
from django.db.models import Sum
from django.http import HttpResponse
from django.utils import timezone
from rest_framework import permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView

from .authentication import blacklist_token, create_token_pair, decode_token
from .models import (
    BlacklistedToken,
    Budget,
    Category,
    PasswordResetToken,
    RecurringTransaction,
    Transaction,
    TransactionType,
    User,
)
from .serializers import (
    BudgetSerializer,
    CategorySerializer,
    ChangePasswordSerializer,
    ForgotPasswordSerializer,
    LoginSerializer,
    RecurringTransactionSerializer,
    RegisterSerializer,
    ResetPasswordSerializer,
    TransactionSerializer,
    UserProfileSerializer,
    UserProfileUpdateSerializer,
)


class RegisterView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        if User.objects.filter(email=data["email"]).exists():
            return Response({"detail": "Email already exists."}, status=status.HTTP_400_BAD_REQUEST)

        user = User.register(
            name=data["name"],
            email=data["email"],
            password=data["password"],
            currency=data.get("currency", "USD"),
        )
        tokens = create_token_pair(user)
        return Response(
            {"user": UserProfileSerializer(user).data, "tokens": tokens},
            status=status.HTTP_201_CREATED,
        )


class LoginView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        try:
            user = User.objects.get(email=data["email"])
        except User.DoesNotExist:
            return Response({"detail": "Invalid credentials."}, status=status.HTTP_401_UNAUTHORIZED)

        if not user.login(data["password"]):
            return Response({"detail": "Invalid credentials."}, status=status.HTTP_401_UNAUTHORIZED)

        return Response({"user": UserProfileSerializer(user).data, "tokens": create_token_pair(user)})


class LogoutView(APIView):
    def post(self, request):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return Response({"detail": "Bearer token required."}, status=status.HTTP_400_BAD_REQUEST)

        token = auth_header.split(" ", 1)[1]
        blacklist_token(token)
        return Response({"detail": "Logged out successfully."})


class RefreshTokenView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        raw_token = request.data.get("refresh")
        if not raw_token:
            return Response({"detail": "Refresh token required."}, status=status.HTTP_400_BAD_REQUEST)

        payload = decode_token(raw_token)
        if payload.get("type") != "refresh":
            return Response({"detail": "Invalid refresh token."}, status=status.HTTP_400_BAD_REQUEST)
        if BlacklistedToken.objects.filter(jti=payload.get("jti")).exists():
            return Response({"detail": "Token has been invalidated."}, status=status.HTTP_401_UNAUTHORIZED)

        user = User.objects.filter(id=payload.get("sub")).first()
        if not user:
            return Response({"detail": "User not found."}, status=status.HTTP_404_NOT_FOUND)

        return Response({"tokens": create_token_pair(user)})


class ForgotPasswordView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = ForgotPasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        email = serializer.validated_data["email"]

        user = User.objects.filter(email=email).first()
        if user:
            reset_token = secrets.token_urlsafe(32)
            PasswordResetToken.objects.create(
                user=user,
                token=reset_token,
                expires_at=timezone.now() + timedelta(hours=1),
            )
            # In production, send reset_token by email.
            return Response({"detail": "Reset link generated.", "reset_token": reset_token})

        return Response({"detail": "If the account exists, a reset link has been generated."})


class ResetPasswordView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = ResetPasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        token = serializer.validated_data["token"]
        new_password = serializer.validated_data["new_password"]

        reset_row = PasswordResetToken.objects.filter(token=token).select_related("user").first()
        if not reset_row or not reset_row.is_valid:
            return Response({"detail": "Invalid or expired reset token."}, status=status.HTTP_400_BAD_REQUEST)

        user = reset_row.user
        user.password_hash = make_password(new_password)
        user.save(update_fields=["password_hash"])

        reset_row.used_at = timezone.now()
        reset_row.save(update_fields=["used_at"])
        return Response({"detail": "Password reset successful."})


class UserMeView(APIView):
    def get(self, request):
        return Response(UserProfileSerializer(request.user).data)

    def put(self, request):
        serializer = UserProfileUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        for key, value in serializer.validated_data.items():
            setattr(request.user, key, value)
        request.user.save()
        return Response(UserProfileSerializer(request.user).data)

    def delete(self, request):
        request.user.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class ChangePasswordView(APIView):
    def put(self, request):
        serializer = ChangePasswordSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        if not request.user.login(serializer.validated_data["old_password"]):
            return Response({"detail": "Old password is incorrect."}, status=status.HTTP_400_BAD_REQUEST)
        request.user.password_hash = make_password(serializer.validated_data["new_password"])
        request.user.save(update_fields=["password_hash"])
        return Response({"detail": "Password updated."})


class TransactionListCreateView(APIView):
    def get(self, request):
        qs = Transaction.objects.filter(user=request.user)
        tx_type = request.query_params.get("type")
        date_from = request.query_params.get("date_from")
        date_to = request.query_params.get("date_to")
        category_id = request.query_params.get("category")

        if tx_type:
            qs = qs.filter(type=tx_type)
        if date_from:
            qs = qs.filter(date__gte=date_from)
        if date_to:
            qs = qs.filter(date__lte=date_to)
        if category_id:
            qs = qs.filter(category_id=category_id)

        return Response(TransactionSerializer(qs.order_by("-date", "-created_at"), many=True).data)

    def post(self, request):
        serializer = TransactionSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save(user=request.user)
        return Response(serializer.data, status=status.HTTP_201_CREATED)


class TransactionDetailView(APIView):
    def _get(self, request, id):
        return Transaction.objects.filter(id=id, user=request.user).first()

    def get(self, request, id):
        tx = self._get(request, id)
        if not tx:
            return Response(status=status.HTTP_404_NOT_FOUND)
        return Response(TransactionSerializer(tx).data)

    def put(self, request, id):
        tx = self._get(request, id)
        if not tx:
            return Response(status=status.HTTP_404_NOT_FOUND)
        serializer = TransactionSerializer(tx, data=request.data, partial=False)
        serializer.is_valid(raise_exception=True)
        serializer.save(user=request.user)
        return Response(serializer.data)

    def delete(self, request, id):
        tx = self._get(request, id)
        if not tx:
            return Response(status=status.HTTP_404_NOT_FOUND)
        tx.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class TransactionSummaryView(APIView):
    def get(self, request):
        period = request.query_params.get("period", "monthly")
        summary = list(Transaction.getSummary(period=period, user_id=request.user.id))
        return Response({"period": period, "summary": summary})


class TransactionBalanceView(APIView):
    def get(self, request):
        balance = Transaction.getBalance(request.user.id)
        return Response({"balance": balance})


class TransactionExportView(APIView):
    def get(self, request):
        export_format = request.query_params.get("format", "csv")
        if export_format.lower() != "csv":
            return Response({"detail": "Only CSV export is supported for now."}, status=400)

        response = HttpResponse(content_type="text/csv")
        response["Content-Disposition"] = 'attachment; filename="transactions.csv"'
        writer = csv.writer(response)
        writer.writerow(["id", "amount", "type", "description", "date", "category"])
        for tx in Transaction.objects.filter(user=request.user).order_by("-date"):
            writer.writerow([tx.id, tx.amount, tx.type, tx.description, tx.date, tx.category_id])
        return response


class CategoryListCreateView(APIView):
    def get(self, request):
        categories = Category.getByUser(request.user.id).order_by("name")
        return Response(CategorySerializer(categories, many=True).data)

    def post(self, request):
        serializer = CategorySerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save(user=request.user, is_default=False)
        return Response(serializer.data, status=status.HTTP_201_CREATED)


class CategoryDetailView(APIView):


    def _get(self, request, id):
        return Category.objects.filter(id=id, user=request.user, is_default=False).first()
    
    def get(self, request, id):
        category = self._get(request, id)
        if not category:
            return Response(status=status.HTTP_404_NOT_FOUND)
        return Response(CategorySerializer(category).data)

    def put(self, request, id):
        category = self._get(request, id)
        if not category:
            return Response(status=status.HTTP_404_NOT_FOUND)
        serializer = CategorySerializer(category, data=request.data, partial=False)
        serializer.is_valid(raise_exception=True)
        serializer.save(user=request.user, is_default=False)
        return Response(serializer.data)

    def delete(self, request, id):
        category = self._get(request, id)
        if not category:
            return Response(status=status.HTTP_404_NOT_FOUND)
        category.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class BudgetListCreateView(APIView):
    def get(self, request):
        today = timezone.localdate()
        budgets = Budget.objects.filter(user=request.user, end_date__gte=today).order_by("-start_date")
        return Response(BudgetSerializer(budgets, many=True).data)

    def post(self, request):
        serializer = BudgetSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save(user=request.user)
        return Response(serializer.data, status=status.HTTP_201_CREATED)


class BudgetDetailView(APIView):
    def _get(self, request, id):
        return Budget.objects.filter(id=id, user=request.user).first()

    def get(self, request, id):
        budget = self._get(request, id)
        if not budget:
            return Response(status=status.HTTP_404_NOT_FOUND)
        return Response(BudgetSerializer(budget).data)

    def put(self, request, id):
        budget = self._get(request, id)
        if not budget:
            return Response(status=status.HTTP_404_NOT_FOUND)
        serializer = BudgetSerializer(budget, data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save(user=request.user)
        return Response(serializer.data)

    def delete(self, request, id):
        budget = self._get(request, id)
        if not budget:
            return Response(status=status.HTTP_404_NOT_FOUND)
        budget.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class RecurringListCreateView(APIView):
    def get(self, request):
        recurring = RecurringTransaction.objects.filter(user=request.user).order_by("next_execution")
        return Response(RecurringTransactionSerializer(recurring, many=True).data)

    def post(self, request):
        serializer = RecurringTransactionSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save(user=request.user, is_active=True)
        return Response(serializer.data, status=status.HTTP_201_CREATED)


class RecurringPauseView(APIView):
    def patch(self, request, id):
        item = RecurringTransaction.objects.filter(id=id, user=request.user).first()
        if not item:
            return Response(status=status.HTTP_404_NOT_FOUND)
        item.pause()
        return Response({"detail": "Recurring transaction paused."})


class RecurringResumeView(APIView):
    def patch(self, request, id):
        item = RecurringTransaction.objects.filter(id=id, user=request.user).first()
        if not item:
            return Response(status=status.HTTP_404_NOT_FOUND)
        item.resume()
        return Response({"detail": "Recurring transaction resumed."})


class RecurringDeleteView(APIView):
    def delete(self, request, id):
        item = RecurringTransaction.objects.filter(id=id, user=request.user).first()
        if not item:
            return Response(status=status.HTTP_404_NOT_FOUND)
        item.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


class MonthlyReportView(APIView):
    def get(self, request):
        today = timezone.localdate()
        transactions = Transaction.objects.filter(
            user=request.user, date__year=today.year, date__month=today.month
        )
        income = transactions.filter(type=TransactionType.INCOME).aggregate(total=Sum("amount"))["total"] or Decimal("0.00")
        expense = transactions.filter(type=TransactionType.EXPENSE).aggregate(total=Sum("amount"))["total"] or Decimal("0.00")
        return Response({"month": today.month, "year": today.year, "income": income, "expense": expense, "balance": income - expense})


class ReportByCategoryView(APIView):
    def get(self, request):
        rows = (
            Transaction.objects.filter(user=request.user)
            .values("category__id", "category__name", "type")
            .annotate(total=Sum("amount"))
            .order_by("category__name")
        )
        return Response({"results": list(rows)})


class TrendsReportView(APIView):
    def get(self, request):
        months = int(request.query_params.get("months", 6))
        start = timezone.localdate().replace(day=1) - timedelta(days=31 * (months - 1))
        rows = (
            Transaction.objects.filter(user=request.user, date__gte=start)
            .extra(select={"month": "strftime('%%Y-%%m', date)"})
            .values("month", "type")
            .annotate(total=Sum("amount"))
            .order_by("month")
        )
        return Response({"months": months, "results": list(rows)})


class YearlyReportView(APIView):
    def get(self, request):
        year = int(request.query_params.get("year", timezone.localdate().year))
        qs = Transaction.objects.filter(user=request.user, date__year=year)
        income = qs.filter(type=TransactionType.INCOME).aggregate(total=Sum("amount"))["total"] or Decimal("0.00")
        expense = qs.filter(type=TransactionType.EXPENSE).aggregate(total=Sum("amount"))["total"] or Decimal("0.00")
        return Response({"year": year, "income": income, "expense": expense, "balance": income - expense})
