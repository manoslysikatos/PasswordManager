import { Module } from '@nestjs/common';
import { CredentialsController, RotationTasksController, VaultCredentialsController } from './credentials.controller.js';
import { CredentialsService } from './credentials.service.js';

@Module({
  controllers: [VaultCredentialsController, CredentialsController, RotationTasksController],
  providers: [CredentialsService],
})
export class CredentialsModule {}
