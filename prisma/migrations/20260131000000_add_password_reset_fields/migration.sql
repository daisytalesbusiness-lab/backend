ALTER TABLE "User" ADD COLUMN     "resetPasswordTokenHash" TEXT;
ALTER TABLE "User" ADD COLUMN     "resetPasswordTokenExpiresAt" TIMESTAMP(3);

CREATE UNIQUE INDEX "User_resetPasswordTokenHash_key" ON "User"("resetPasswordTokenHash");
